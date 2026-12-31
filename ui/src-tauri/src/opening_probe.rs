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
        for cycle in 0..3 {
            let Some(main) = app.get_webview_window("main") else {
                break;
            };
            if main.close().is_err() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(700)).await;
            crate::opening::begin("probe_open");
            if cycle == 1 && crate::demo::is_demo_mode() {
                crate::service_client::show_desktop_toast(&app, &crate::service_client::ToastPayload {
                    alert_id: None,
                    kind: "test".into(),
                    severity: "info".into(),
                    app_name: None,
                    exe_path: None,
                    title: "Nettle reopen test".into(),
                    body: "Testing notification and tray activation".into(),
                    data_json: "{}".into(),
                });
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            let handle = app.clone();
            let _ = app.run_on_main_thread(move || {
                if cycle == 1 && crate::demo::is_demo_mode() {
                    crate::open_alert_from_toast(handle.clone(), None);
                }
                // Exercise the two tray callbacks on the native event loop.
                crate::request_main_window(&handle);
                crate::request_main_window(&handle);
            });
            tokio::time::sleep(std::time::Duration::from_secs(4)).await;
            if let Some(win) = app.get_webview_window("main")
                && win.is_visible().unwrap_or(false)
            {
                crate::opening::mark("probe_visible", None);
            }
        }
        app.exit(0);
    });
}
