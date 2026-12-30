// SPDX-License-Identifier: GPL-3.0-or-later
//! Resume the desktop client independently of the service and its firewall rules.
use std::sync::{
    Arc, LazyLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::time::{Duration, SystemTime};
use tauri::{AppHandle, Emitter, Manager, WebviewWindow};
use tokio::sync::{Notify, watch};

static RESUMED: Notify = Notify::const_new();
static EPOCH: LazyLock<watch::Sender<u64>> = LazyLock::new(|| watch::channel(0).0);
static ACK: AtomicU64 = AtomicU64::new(0);

pub fn subscribe() -> watch::Receiver<u64> {
    EPOCH.subscribe()
}

#[cfg(windows)]
fn register() {
    use std::ffi::c_void;
    use windows::Win32::{
        Foundation::HANDLE,
        System::Power::{
            DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification,
        },
        UI::WindowsAndMessaging::{
            DEVICE_NOTIFY_CALLBACK, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMECRITICAL,
            PBT_APMRESUMESUSPEND,
        },
    };
    unsafe extern "system" fn callback(_: *const c_void, event: u32, _: *const c_void) -> u32 {
        if matches!(
            event,
            PBT_APMRESUMEAUTOMATIC | PBT_APMRESUMESUSPEND | PBT_APMRESUMECRITICAL
        ) {
            RESUMED.notify_one();
        }
        0
    }
    // One process-lifetime registration. The callback has no borrowed application state.
    let params = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(callback),
        Context: std::ptr::null_mut(),
    }));
    let mut handle = std::ptr::null_mut();
    let result = unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            HANDLE(std::ptr::from_mut(params).cast()),
            &mut handle,
        )
    };
    if result.is_err() {
        eprintln!(
            "Nettle: power notifications unavailable ({result:?}), using clock gap detection"
        );
    }
}

#[tauri::command]
pub fn wake_ack(window: WebviewWindow, generation: u64) {
    if window.label() == "main" && generation == *EPOCH.borrow() {
        ACK.store(generation, Ordering::Release);
    }
}

fn visible(win: &WebviewWindow) -> bool {
    win.is_visible().unwrap_or(false) && !win.is_minimized().unwrap_or(true)
}

pub fn focused(app: &AppHandle, active: &AtomicBool) {
    if let Some(win) = app.get_webview_window("main").filter(visible) {
        active.store(true, Ordering::SeqCst);
        crate::set_main_webview_memory_target(&win, true);
        let _ = app.emit("nettle:window-active", true);
    }
}

fn needs_probe(generation: u64, current: u64, ack: u64) -> bool {
    generation == current && ack != generation
}

async fn check_renderer(app: AppHandle, active: Arc<AtomicBool>, generation: u64) {
    // Give WebView2 time to resume. Never unminimize a window or reopen a closed one.
    let opening = crate::opening::current_generation();
    for attempt in 0..=2 {
        tokio::time::sleep(Duration::from_secs(if attempt == 0 { 1 } else { 10 })).await;
        if !needs_probe(generation, *EPOCH.borrow(), ACK.load(Ordering::Acquire))
            || !crate::opening::is_current(opening)
        {
            return;
        }
        let Some(win) = app.get_webview_window("main") else {
            return;
        };
        if !visible(&win) {
            return;
        }
        if attempt == 0 {
            focused(&app, &active);
        }
        if attempt < 2 {
            if app.emit("nettle:wake-probe", generation).is_err() {
                return;
            }
        } else if needs_probe(generation, *EPOCH.borrow(), ACK.load(Ordering::Acquire))
            && crate::opening::is_current(opening)
        {
            eprintln!("Nettle: main window missed both resume probes, reloading");
            let _ = win.reload();
        }
    }
}

fn clock_gap(before: SystemTime, now: SystemTime) -> bool {
    now.duration_since(before)
        .is_ok_and(|d| d >= Duration::from_secs(20))
}

pub fn start(app: AppHandle, active: Arc<AtomicBool>) {
    #[cfg(windows)]
    register();
    tauri::async_runtime::spawn(async move {
        let mut previous = SystemTime::now();
        let mut generation = 0;
        loop {
            let notified = tokio::time::timeout(Duration::from_secs(5), RESUMED.notified())
                .await
                .is_ok();
            let now = SystemTime::now();
            let gap = clock_gap(previous, now);
            previous = now;
            if !notified && !gap {
                continue;
            }
            // Automatic and user resume often arrive together.
            tokio::time::sleep(Duration::from_millis(500)).await;
            let _ = tokio::time::timeout(Duration::from_millis(1), RESUMED.notified()).await;
            generation += 1;
            EPOCH.send_replace(generation);
            tauri::async_runtime::spawn(check_renderer(app.clone(), active.clone(), generation));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_a_long_forward_gap_counts_as_resume() {
        let now = SystemTime::now();
        assert!(!clock_gap(now, now + Duration::from_secs(5)));
        assert!(!clock_gap(now, now - Duration::from_secs(60)));
        assert!(clock_gap(now, now + Duration::from_secs(3600)));
    }

    #[test]
    fn healthy_and_superseded_windows_are_never_reloaded() {
        assert!(!needs_probe(2, 2, 2));
        assert!(!needs_probe(1, 2, 0));
        assert!(needs_probe(2, 2, 1));
    }
}
