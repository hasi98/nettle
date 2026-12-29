// SPDX-License-Identifier: GPL-3.0-or-later
use std::net::IpAddr;
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

use nettle_core::web::{self, Fetched};
use windows::core::{HSTRING, PWSTR};
use windows::Win32::Foundation::ERROR_SUCCESS;
use windows::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
    RRF_RT_REG_DWORD, RRF_RT_REG_QWORD,
};

use super::engine::WinDivert;
use super::{Engine, Policy, Seen, System};
use crate::protection::{net_adapters, own_programs, windows_dir};
use crate::runner::now_utc_secs;
use crate::speed_limits::assets;

pub struct ThisPc;

impl System for ThisPc {
    fn check(&self) -> Result<(), String> {
        assets()
    }

    fn start(&self, policy: Arc<Policy>, seen: Seen) -> Result<Box<dyn Engine>, String> {
        WinDivert::start(policy, seen).map(|e| Box::new(e) as Box<dyn Engine>)
    }

    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        on_data: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<Fetched, String> {
        web::fetch(url, etag, on_data)
    }

    fn flush_dns(&self) {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let result = Command::new(windows_dir().join(r"System32\ipconfig.exe"))
            .arg("/flushdns")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn();
        if let Err(error) = result {
            tracing::warn!(%error, "Could not clear the DNS cache");
        }
    }

    fn has_encrypted_dns(&self) -> bool {
        const POLICY: &str = r"SOFTWARE\Policies\Microsoft\Windows NT\DNSClient";
        const REQUIRED: u64 = 3;
        if number(POLICY, "DoHPolicy") == Some(REQUIRED) {
            return true;
        }
        let adapters = net_adapters().unwrap_or_default();
        adapters.iter().filter(|a| a.up).any(|a| is_encrypted(&a.id, &a.dns))
    }

    fn own_programs(&self) -> Vec<String> {
        own_programs()
    }

    fn svchost(&self) -> String {
        windows_dir().join(r"System32\svchost.exe").to_string_lossy().into_owned()
    }

    fn now(&self) -> i64 {
        now_utc_secs()
    }
}

/// The settings of Windows 11 for an adapter have a key for each DNS server. Those of servers that
/// were changed since then can still be there.
fn is_encrypted(adapter: &str, servers: &[IpAddr]) -> bool {
    /// By itself, with a given address, or when the server is known.
    const ON: u64 = 1 | 2 | 8;
    ["Doh", "Doh6"].iter().any(|kind| {
        let key = format!(
            r"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{adapter}\DohInterfaceSettings\{kind}"
        );
        subkeys(&key).iter().any(|server| {
            server.parse().is_ok_and(|ip| servers.contains(&ip))
                && number(&format!(r"{key}\{server}"), "DohFlags").is_some_and(|f| f & ON != 0)
        })
    })
}

fn number(key: &str, name: &str) -> Option<u64> {
    let mut value = 0u64;
    let mut size = size_of::<u64>() as u32;
    // SAFETY: the names end with a zero, and `size` is the size of the number in bytes. A shorter
    // number fills the lower half.
    let code = unsafe {
        RegGetValueW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(key),
            &HSTRING::from(name),
            RRF_RT_REG_DWORD | RRF_RT_REG_QWORD,
            None,
            Some((&raw mut value).cast()),
            Some(&mut size),
        )
    };
    (code == ERROR_SUCCESS).then_some(value)
}

fn subkeys(key: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut open = HKEY::default();
    // SAFETY: the texts end with a zero, Windows gets the size of the buffer, and the key is closed.
    unsafe {
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(key), 0, KEY_READ, &mut open)
            != ERROR_SUCCESS
        {
            return names;
        }
        for index in 0..64 {
            let mut text = [0u16; 256];
            let mut len = text.len() as u32;
            let name = PWSTR(text.as_mut_ptr());
            if RegEnumKeyExW(open, index, name, &mut len, None, PWSTR::null(), None, None)
                != ERROR_SUCCESS
            {
                break;
            }
            names.push(String::from_utf16_lossy(&text[..(len as usize).min(text.len())]));
        }
        let _ = RegCloseKey(open);
    }
    names
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only reads.
    #[test]
    fn reads_the_registry() {
        let key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
        assert!(number(key, "CurrentMajorVersionNumber").is_some_and(|n| n >= 10));
        assert!(subkeys(key).iter().any(|k| k == "ProfileList"));
        assert!(number(key, "Nettle").is_none() && subkeys(r"SOFTWARE\Nettle test").is_empty());
        ThisPc.has_encrypted_dns();
    }
}
