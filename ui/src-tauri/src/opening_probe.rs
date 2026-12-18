// SPDX-License-Identifier: GPL-3.0-or-later
//! Opt-in Windows smoke probe. Exercises the native reopen path without a shell click.
use tauri::Manager;

pub fn start(app: tauri::AppHandle) {
    if std::env::var_os("NETTLE_UI_REOPEN_PROBE").as_deref() != Some(std::ffi::OsStr::new("1"))
        || std::env::var_os("NETTLE_UI_OPEN_TRACE").is_none()
    {
        return;
    }
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        for _ in 0..3 {
            let Some(main) = app.get_webview_window("main") else {
                break;
            };
            if main.close().is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || {
                crate::opening::begin("probe_open");
                let flags = handle.state::<crate::RuntimeFlags>();
                crate::ensure_main_window(&handle, &flags.window_active);
            });
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
        }
        app.exit(0);
    });
}
