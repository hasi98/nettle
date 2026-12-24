// SPDX-License-Identifier: GPL-3.0-or-later

use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use windows::Win32::Foundation::HANDLE;
use windows::Win32::System::Threading::{
    INFINITE, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_SYNCHRONIZE, QueryFullProcessImageNameW, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MessageBoxW};
use windows::core::{HSTRING, PWSTR, w};

use nettle_service::service_scm;

pub fn run() {
    if let Err(error) = monitor() {
        unsafe {
            let _ = MessageBoxW(
                None,
                &HSTRING::from(error),
                w!("Nettle monitoring"),
                MB_ICONERROR,
            );
        }
        std::process::exit(1);
    }
}

fn monitor() -> Result<(), String> {
    let pid = std::env::args()
        .nth(2)
        .and_then(|id| id.parse::<u32>().ok())
        .filter(|id| *id != std::process::id())
        .ok_or("Invalid Nettle parent process")?;
    if !nettle_service::is_elevated().map_err(|e| e.to_string())? {
        return Err("Monitoring needs administrator permission.".into());
    }
    // Hold the process handle throughout capture so PID reuse cannot extend the session.
    let raw = unsafe {
        OpenProcess(
            PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION,
            false,
            pid,
        )
    }
    .map_err(|e| e.to_string())?;
    let parent = unsafe { OwnedHandle::from_raw_handle(raw.0) };
    let mut path = vec![0u16; 32768];
    let mut len = path.len() as u32;
    unsafe {
        QueryFullProcessImageNameW(raw, PROCESS_NAME_WIN32, PWSTR(path.as_mut_ptr()), &mut len)
    }
    .map_err(|e| e.to_string())?;
    let path = std::path::PathBuf::from(std::ffi::OsString::from_wide(&path[..len as usize]));
    if path != std::env::current_exe().map_err(|e| e.to_string())? {
        return Err("Monitoring must be launched by this Nettle executable.".into());
    }
    let shutdown = Arc::new(AtomicBool::new(false));
    let stop = shutdown.clone();
    std::thread::Builder::new()
        .name("nettle-parent".into())
        .spawn(move || {
            unsafe {
                WaitForSingleObject(HANDLE(parent.as_raw_handle()), INFINITE);
            }
            stop.store(true, Ordering::SeqCst);
        })
        .map_err(|e| e.to_string())?;
    // Only after the user chose this copy over the installed service, which returns when this copy closes.
    let replace = std::env::args().nth(3).as_deref() == Some("--replace-installed")
        && service_scm::is_installed_service_running();
    if replace {
        service_scm::stop_installed_service()?;
    }
    let result = nettle_service::runner::run_with_ready(shutdown, Some(pid), || {});
    if replace {
        let _ = service_scm::start_service_cmd();
    }
    result
}
