// SPDX-License-Identifier: GPL-3.0-or-later

mod demo;
mod icons;
mod service_client;
mod settings;
mod tray;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use service_client::{
    spawn_live_ws_loop, AppDomainRow, AppSummary, ConnectionRow, EnrichmentStatus, GroupRow,
    NettleClient, ServiceStatus, UsageResponse,
};
use settings::{
    apply_window_vibrancy, detect_os_reduce_transparency, load_settings, save_settings, ThemeMode,
    UiSettings,
};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

struct RuntimeFlags {
    window_active: Arc<AtomicBool>,
}

#[tauri::command]
async fn get_service_status(client: State<'_, NettleClient>) -> Result<ServiceStatus, String> {
    client.get_status().await
}

#[tauri::command]
async fn get_apps(client: State<'_, NettleClient>) -> Result<Vec<AppSummary>, String> {
    client.get_apps().await
}

#[tauri::command]
async fn get_usage(
    client: State<'_, NettleClient>,
    from: i64,
    to: i64,
    resolution: Option<String>,
    app_id: Option<i64>,
) -> Result<UsageResponse, String> {
    client.get_usage(from, to, resolution, app_id).await
}

#[tauri::command]
async fn get_connections(
    client: State<'_, NettleClient>,
    app_id: i64,
    day: Option<i64>,
) -> Result<Vec<ConnectionRow>, String> {
    client.get_connections(app_id, day).await
}

#[tauri::command]
async fn get_app_domains(
    client: State<'_, NettleClient>,
    app_id: i64,
    day: Option<i64>,
) -> Result<Vec<AppDomainRow>, String> {
    client.get_app_domains(app_id, day).await
}

#[tauri::command]
async fn get_groups(
    client: State<'_, NettleClient>,
    by: String,
    from: Option<i64>,
    to: Option<i64>,
    app_id: Option<i64>,
) -> Result<Vec<GroupRow>, String> {
    client.get_groups(&by, from, to, app_id).await
}

#[tauri::command]
async fn get_enrichment_status(client: State<'_, NettleClient>) -> Result<EnrichmentStatus, String> {
    client.get_enrichment_status().await
}

#[tauri::command]
async fn get_app_icon(exe_path: String) -> Option<String> {
    tokio::task::spawn_blocking(move || icons::get_app_icon_data_uri(&exe_path))
        .await
        .ok()
        .flatten()
}

#[tauri::command]
fn get_ui_settings() -> UiSettings {
    load_settings()
}

#[tauri::command]
fn save_ui_settings(app: AppHandle, settings: UiSettings, is_dark: bool) -> Result<(), String> {
    save_settings(&settings)?;
    if let Some(win) = app.get_webview_window("main") {
        apply_window_vibrancy(&win, settings.window_vibrancy, is_dark);
    }
    Ok(())
}

#[tauri::command]
fn get_os_reduce_transparency() -> bool {
    detect_os_reduce_transparency()
}

#[tauri::command]
fn is_demo_mode() -> bool {
    demo::is_demo_mode()
}

#[tauri::command]
fn open_main_window(app: AppHandle, flags: State<'_, RuntimeFlags>) {
    if let Some(popup) = app.get_webview_window("tray-popup") {
        let _ = popup.hide();
    }
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        flags.window_active.store(true, Ordering::SeqCst);
        let _ = app.emit("nettle:window-active", true);
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let paused_live = Arc::new(AtomicBool::new(false));
    let window_active = Arc::new(AtomicBool::new(true));

    let paused_setup = Arc::clone(&paused_live);
    let active_setup = Arc::clone(&window_active);
    let active_events = Arc::clone(&window_active);

    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(NettleClient::new())
        .manage(RuntimeFlags {
            window_active: Arc::clone(&window_active),
        })
        .setup(move |app| {
            let initial = load_settings();
            if initial.window_vibrancy
                && let Some(win) = app.get_webview_window("main")
            {
                let dark = initial.theme != ThemeMode::Light;
                apply_window_vibrancy(&win, true, dark);
            }
            tray::setup_tray(app.handle(), Arc::clone(&paused_setup), Arc::clone(&active_setup))?;
            spawn_live_ws_loop(app.handle().clone(), paused_setup, active_setup);
            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() == "main" {
                match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        let _ = window.hide();
                        active_events.store(false, Ordering::SeqCst);
                        let _ = window.app_handle().emit("nettle:window-active", false);
                    }
                    WindowEvent::Resized(_) => {
                        let minimized = window.is_minimized().unwrap_or(false);
                        let visible = window.is_visible().unwrap_or(true);
                        let active = visible && !minimized;
                        active_events.store(active, Ordering::SeqCst);
                        let _ = window.app_handle().emit("nettle:window-active", active);
                    }
                    _ => {}
                }
            } else if window.label() == "tray-popup"
                && let WindowEvent::Focused(false) = event
            {
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_service_status,
            get_apps,
            get_usage,
            get_connections,
            get_app_domains,
            get_groups,
            get_enrichment_status,
            get_app_icon,
            get_ui_settings,
            save_ui_settings,
            get_os_reduce_transparency,
            is_demo_mode,
            open_main_window,
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
