// SPDX-License-Identifier: GPL-3.0-or-later

use std::collections::HashMap;
use std::path::Path;
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, FILETIME, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, GetProcessTimes, OpenProcess, OpenProcessToken,
    QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

struct OwnedHandle(HANDLE);

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }
}

/// Returns true if the current process is running with elevated (Administrator) privileges.
pub fn is_elevated() -> Result<bool, String> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
    }
    let _token_guard = OwnedHandle(token);

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned_len = 0u32;
    unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned_len,
        )
        .map_err(|e| format!("GetTokenInformation(TokenElevation) failed: {e}"))?;
    }

    Ok(elevation.TokenIsElevated != 0)
}

#[derive(Debug, Clone)]
struct CachedProcess {
    start_time: Option<u64>,
    name: String,
}

#[derive(Debug, Default)]
pub struct ProcessResolver {
    cache: HashMap<u32, CachedProcess>,
}

impl ProcessResolver {
    pub fn new() -> Self {
        Self::default()
    }

    /// Queries the process start time (FILETIME as u64) and image name if the process is still alive.
    /// Falls back to cached name for exited processes, and invalidates the cache on PID reuse.
    pub fn resolve(&mut self, pid: u32) -> (String, Option<u64>) {
        if pid == 0 {
            return ("System Idle Process".to_string(), Some(0));
        }
        if pid == 4 {
            return ("System".to_string(), Some(0));
        }

        match query_live_process(pid) {
            LiveProcessInfo::Alive { name, start_time } => {
                self.cache.insert(
                    pid,
                    CachedProcess {
                        start_time,
                        name: name.clone(),
                    },
                );
                (name, start_time)
            }
            LiveProcessInfo::AccessDenied => {
                if let Some(cached) = self.cache.get(&pid) {
                    (cached.name.clone(), cached.start_time)
                } else {
                    ("<access denied>".to_string(), None)
                }
            }
            LiveProcessInfo::ExitedOrMissing => {
                if let Some(cached) = self.cache.get(&pid) {
                    (cached.name.clone(), cached.start_time)
                } else {
                    ("<exited>".to_string(), None)
                }
            }
        }
    }
}

enum LiveProcessInfo {
    Alive {
        name: String,
        start_time: Option<u64>,
    },
    AccessDenied,
    ExitedOrMissing,
}

fn query_live_process(pid: u32) -> LiveProcessInfo {
    let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
        Ok(h) => h,
        Err(err) => {
            if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                return LiveProcessInfo::AccessDenied;
            }
            return LiveProcessInfo::ExitedOrMissing;
        }
    };
    let _guard = OwnedHandle(handle);

    let start_time = query_process_start_time(handle);

    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    let ok = unsafe {
        QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
    };

    let name = if ok.is_ok() && len > 0 {
        let full_path = String::from_utf16_lossy(&buf[..len as usize]);
        Path::new(&full_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&full_path)
            .to_string()
    } else {
        format!("pid:{pid}")
    };

    LiveProcessInfo::Alive { name, start_time }
}

fn query_process_start_time(handle: HANDLE) -> Option<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
}
