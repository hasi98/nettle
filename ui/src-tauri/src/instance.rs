// SPDX-License-Identifier: GPL-3.0-or-later

//! One GUI per Windows user and interactive session. The portable monitor
//! bypasses GUI startup, so it never competes with its own parent.

use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicU32, Ordering};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use windows::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_SUCCESS, GetLastError, HANDLE, INVALID_HANDLE_VALUE, SetLastError,
    WAIT_OBJECT_0,
};
use windows::Win32::Security::{
    GetLengthSid, GetTokenInformation, SECURITY_MAX_SID_SIZE, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows::Win32::System::Memory::{
    CreateFileMappingW, FILE_MAP_READ, FILE_MAP_WRITE, MapViewOfFile, OpenFileMappingW,
    PAGE_READWRITE, UnmapViewOfFile,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, INFINITE, OpenProcessToken, SetEvent, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow;
use windows::core::{HSTRING, Result};

pub(crate) struct Instance {
    event: OwnedHandle,
    _foreground: Option<OwnedHandle>,
}

fn user_key() -> Result<String> {
    #[repr(C)]
    struct User {
        info: TOKEN_USER,
        sid: [u8; SECURITY_MAX_SID_SIZE as usize],
    }
    let mut user = User {
        info: TOKEN_USER::default(),
        sid: [0; SECURITY_MAX_SID_SIZE as usize],
    };
    // SAFETY: TokenUser writes a TOKEN_USER followed by its SID into this
    // aligned buffer. Copy the identifier before the buffer goes out of scope.
    unsafe {
        let mut raw = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw)?;
        let _token = OwnedHandle::from_raw_handle(raw.0);
        GetTokenInformation(
            raw,
            TokenUser,
            Some((&raw mut user).cast()),
            size_of::<User>() as u32,
            &mut 0,
        )?;
        let sid = user.info.User.Sid;
        let bytes = std::slice::from_raw_parts(sid.0.cast::<u8>(), GetLengthSid(sid) as usize);
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }
}

pub(crate) fn acquire(hidden: bool) -> Result<Option<Instance>> {
    let mode = if crate::demo::is_demo_mode() {
        "demo"
    } else {
        "gui"
    };
    acquire_named(
        &format!(r"Local\com.nettle.desktop.{mode}.{}", user_key()?),
        hidden,
    )
}

fn acquire_named(name: &str, hidden: bool) -> Result<Option<Instance>> {
    let event_name = HSTRING::from(name);
    // Creating the auto-reset event also elects the owner. A launch during
    // Tauri startup stays signalled until listen starts. Windows releases
    // the name when the last handle closes, even after a crash.
    // SAFETY: Non-inheritable handle with the token's default ACL, owned once.
    let (raw, existing) = unsafe {
        SetLastError(ERROR_SUCCESS);
        let raw = CreateEventW(None, false, false, &event_name)?;
        (raw, GetLastError() == ERROR_ALREADY_EXISTS)
    };
    let event = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    if existing {
        if !hidden {
            let _ = foreground(name, false);
            // SAFETY: event owns raw until after the signal.
            unsafe { SetEvent(raw)? };
        }
        return Ok(None);
    }
    Ok(Some(Instance {
        event,
        _foreground: foreground(name, true).ok(),
    }))
}

// A Start menu launch may transfer its foreground permission to the tray
// process. Keep this best-effort, independent of the actual reopen signal.
// The mapping contains only a PID and cannot carry commands or arguments.
fn foreground(name: &str, publish: bool) -> Result<OwnedHandle> {
    let key = HSTRING::from(format!("{name}.pid"));
    const SIZE: usize = size_of::<AtomicU32>();
    // SAFETY: A page-aligned view spans one atomic PID. The owner retains
    // the mapping handle, but neither process retains a pointer to the view.
    unsafe {
        let (raw, access) = if publish {
            (
                CreateFileMappingW(
                    INVALID_HANDLE_VALUE,
                    None,
                    PAGE_READWRITE,
                    0,
                    SIZE as u32,
                    &key,
                )?,
                FILE_MAP_WRITE,
            )
        } else {
            (
                OpenFileMappingW(FILE_MAP_READ.0, false, &key)?,
                FILE_MAP_READ,
            )
        };
        let mapping = OwnedHandle::from_raw_handle(raw.0);
        let view = MapViewOfFile(raw, access, 0, 0, SIZE);
        if view.Value.is_null() {
            return Err(windows::core::Error::from_thread());
        }
        let pid = &*view.Value.cast::<AtomicU32>();
        if publish {
            pid.store(std::process::id(), Ordering::Release);
        } else {
            let target = pid.load(Ordering::Acquire);
            if target != 0 && target != u32::MAX {
                let _ = AllowSetForegroundWindow(target);
            }
        }
        UnmapViewOfFile(view)?;
        Ok(mapping)
    }
}

impl Instance {
    fn wait(&self, timeout: u32) -> bool {
        // SAFETY: The waiting thread owns the event for the entire wait.
        unsafe { WaitForSingleObject(HANDLE(self.event.as_raw_handle()), timeout) == WAIT_OBJECT_0 }
    }

    pub(crate) fn listen(self, app: tauri::AppHandle) -> std::io::Result<()> {
        std::thread::Builder::new()
            .name("nettle-reopen".into())
            .spawn(move || {
                while self.wait(INFINITE) {
                    crate::request_main_window(&app);
                }
            })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn secondary_launch() {
        let Ok(name) = std::env::var("NETTLE_TEST_INSTANCE") else {
            return;
        };
        let hidden = std::env::var_os("NETTLE_TEST_HIDDEN").is_some();
        assert!(acquire_named(&name, hidden).unwrap().is_none());
    }

    #[test]
    fn forwards_before_listener_starts_and_releases_on_exit() {
        let name = format!(
            r"Local\Nettle.test.{}.{}",
            user_key().unwrap(),
            std::process::id()
        );
        let primary = acquire_named(&name, true).unwrap().unwrap();
        let launch = |hidden| {
            let mut cmd = Command::new(std::env::current_exe().unwrap());
            cmd.args(["--exact", "instance::tests::secondary_launch"])
                .env("NETTLE_TEST_INSTANCE", &name)
                .env_remove("NETTLE_TEST_HIDDEN");
            if hidden {
                cmd.env("NETTLE_TEST_HIDDEN", "1");
            }
            assert!(cmd.status().unwrap().success());
        };
        launch(true);
        assert!(!primary.wait(0));
        launch(false);
        assert!(primary.wait(0));
        assert!(!primary.wait(0));
        drop(primary);
        assert!(acquire_named(&name, false).unwrap().is_some());
    }
}
