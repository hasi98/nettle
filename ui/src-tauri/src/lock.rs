// SPDX-License-Identifier: GPL-3.0-or-later

//! The lock of this PC, as the window sees it. The service decides; this only asks.

use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_CANCELLED, HANDLE, HWND};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TokenElevationType, TokenElevationTypeLimited, TOKEN_ELEVATION, TOKEN_ELEVATION_TYPE, TOKEN_INFORMATION_CLASS, TOKEN_QUERY};
use windows::Win32::System::Threading::{GetCurrentProcess, GetExitCodeProcess, OpenProcessToken, WaitForSingleObject, INFINITE};
use windows::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

use crate::remote::{passcode_problem, HostStatus, Remote};
use crate::service_client::NettleClient;

type Client<'a> = State<'a, NettleClient>;

/// Whether the user of this PC can approve as an administrator without anyone else's password.
pub fn is_admin_account() -> bool {
    fn read<T: Default>(token: HANDLE, class: TOKEN_INFORMATION_CLASS) -> Option<T> {
        let mut value = T::default();
        let size = size_of::<T>() as u32;
        // SAFETY: `value` is as large as `size` says, and both callers ask for the class that fills a `T`.
        unsafe { GetTokenInformation(token, class, Some((&raw mut value).cast()), size, &mut 0).ok()?; }
        Some(value)
    }
    let mut token = HANDLE::default();
    // SAFETY: the token is closed once, after the last use.
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let kind = read::<TOKEN_ELEVATION_TYPE>(token, TokenElevationType);
        let elevated = read::<TOKEN_ELEVATION>(token, TokenElevation);
        let _ = CloseHandle(token);
        kind == Some(TokenElevationTypeLimited) || elevated.is_some_and(|e| e.TokenIsElevated != 0)
    }
}

/// Runs `nettle-service lock ...` after Windows asked for an administrator. `false` if someone said no.
async fn as_admin(app: &AppHandle, args: String) -> Result<bool, String> {
    let service = std::env::current_exe().ok().and_then(|p| p.parent().map(|d| d.join("nettle-service.exe"))).filter(|p| p.exists());
    let service = service.filter(|_| !cfg!(feature = "portable")).ok_or("The lock needs the installed Nettle, not the portable one.")?;
    let window = app.get_webview_window("main").and_then(|w| w.hwnd().ok()).map_or(0, |h| h.0 as isize);
    tauri::async_runtime::spawn_blocking(move || run_elevated(&service, &args, window)).await.map_err(|e| e.to_string())?
}

fn run_elevated(exe: &Path, args: &str, window: isize) -> Result<bool, String> {
    let exe = windows::core::HSTRING::from(exe);
    let args = windows::core::HSTRING::from(args);
    let mut info = SHELLEXECUTEINFOW {
        cbSize: size_of::<SHELLEXECUTEINFOW>() as u32,
        fMask: SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC,
        hwnd: HWND(window as *mut _),
        lpVerb: w!("runas"),
        lpFile: PCWSTR(exe.as_ptr()),
        lpParameters: PCWSTR(args.as_ptr()),
        // Hides only the console. The question is a window of its own.
        nShow: SW_HIDE.0,
        ..Default::default()
    };
    // SAFETY: the texts outlive the calls, and the process handle is closed once.
    unsafe {
        if let Err(e) = ShellExecuteExW(&mut info) {
            let cancelled = e.code() == ERROR_CANCELLED.to_hresult();
            return if cancelled { Ok(false) } else { Err(format!("Windows could not ask for an administrator: {}", e.message())) };
        }
        WaitForSingleObject(info.hProcess, INFINITE);
        let mut code = 1;
        let read = GetExitCodeProcess(info.hProcess, &mut code);
        let _ = CloseHandle(info.hProcess);
        read.map_err(|e| e.message())?;
        match code {
            0 => Ok(true),
            2 => Ok(false),
            _ => Err("Windows could not change the lock.".into()),
        }
    }
}

fn changed(app: &AppHandle) {
    let _ = app.emit("nettle:lock-changed", ());
}

async fn act(app: &AppHandle, client: &NettleClient, action: &str, body: Value) -> Result<(), String> {
    let result = client.lock_action(action, body).await;
    // Also after a wrong passcode, which can start a waiting time.
    changed(app);
    result.map(|_| ())
}

#[tauri::command]
pub async fn lock_status(client: Client<'_>) -> Result<Value, String> {
    let mut lock = client.lock_status().await?;
    lock["admin_account"] = is_admin_account().into();
    Ok(lock)
}

#[tauri::command]
pub async fn lock_open(app: AppHandle, client: Client<'_>, passcode: String) -> Result<(), String> {
    act(&app, &client, "open", json!({ "passcode": passcode })).await
}

#[tauri::command]
pub async fn lock_close(app: AppHandle, client: Client<'_>) -> Result<(), String> {
    act(&app, &client, "close", json!({})).await
}

#[tauri::command]
pub async fn lock_remove(app: AppHandle, client: Client<'_>, passcode: String) -> Result<(), String> {
    act(&app, &client, "remove", json!({ "passcode": passcode })).await
}

/// Changes the passcode with the old one. `new: null` removes it.
#[tauri::command]
pub async fn lock_set_passcode(app: AppHandle, client: Client<'_>, new: Option<String>, old: String) -> Result<(), String> {
    act(&app, &client, "passcode", json!({ "new": new, "old": old })).await
}

/// `action`: on, off, open or passcode. A passcode goes with on and passcode. `false` if someone said no.
#[tauri::command]
pub async fn lock_as_admin(app: AppHandle, client: Client<'_>, action: String, passcode: Option<String>) -> Result<bool, String> {
    let args = match (action.as_str(), &passcode) {
        ("on", None) => "lock on",
        ("on", Some(_)) => "lock on passcode",
        ("passcode", Some(_)) => "lock passcode",
        ("off", None) => "lock off",
        ("open", None) => "lock open",
        _ => return Err("Unknown action.".into()),
    };
    if let Some(problem) = passcode.as_deref().and_then(passcode_problem) {
        return Err(problem);
    }
    let agreed = as_admin(&app, args.into()).await?;
    changed(&app);
    if agreed && passcode.is_some() {
        act(&app, &client, "passcode", json!({ "new": passcode, "old": null })).await?;
    }
    Ok(agreed)
}

/// The answer to another PC that wants to manage this one.
#[tauri::command]
pub async fn lock_answer(app: AppHandle, remote: State<'_, Arc<Remote>>, id: String, accept: bool) -> Result<HostStatus, String> {
    if accept {
        let request = remote.host_status().lock_request.filter(|r| r.id == id).ok_or("The other PC is not asking any more.")?;
        let agreed = as_admin(&app, format!("lock on owner {} {}", request.id, nettle_lock::to_hex(request.name.as_bytes()))).await?;
        changed(&app);
        if !agreed {
            return Err("Nothing was changed. A Windows administrator has to agree.".into());
        }
    }
    remote.host_take_lock_request(&id);
    Ok(remote.host_status())
}
