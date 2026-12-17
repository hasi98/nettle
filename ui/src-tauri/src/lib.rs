// SPDX-License-Identifier: GPL-3.0-or-later

mod demo;
mod icons;
mod service_client;
mod settings;
mod tray;
mod updater;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use service_client::{
    spawn_alerts_ws_loop, spawn_live_ws_loop, AlertSettings, AlertsResponse, AppAlertPrefRow,
    AppDomainRow, AppSummary, AwaySummary, ConnectionRow, EnrichmentStatus, FirewallStatus,
    FwLogRow, FwRuleRow, GroupRow, NettleClient, ServiceStatus, UsageResponse,
};
use settings::{
    apply_window_vibrancy, detect_os_reduce_transparency, load_settings, save_settings, ThemeMode,
    UiSettings,
};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};
use tauri_plugin_autostart::ManagerExt;

struct RuntimeFlags {
    window_active: Arc<AtomicBool>,
}

#[tauri::command]
async fn get_speed_group_related(client: State<'_, NettleClient>, app_id: i64) -> Result<Vec<service_client::RelatedAppExe>, String> {
    client.get_speed_group_related(app_id).await
}

#[tauri::command]
async fn set_speed_group(client: State<'_, NettleClient>, root_id: i64, helper_paths: Vec<String>, upload_bps: Option<u64>, download_bps: Option<u64>) -> Result<service_client::SpeedLimitsResponse, String> {
    client.set_speed_group(root_id, helper_paths, upload_bps, download_bps).await
}

#[tauri::command]
async fn get_speed_limits(client: State<'_, NettleClient>) -> Result<service_client::SpeedLimitsResponse, String> {
    client.get_speed_limits().await
}

#[tauri::command]
async fn set_speed_limit(
    client: State<'_, NettleClient>,
    app_id: i64,
    upload_bps: Option<u64>,
    download_bps: Option<u64>,
) -> Result<service_client::SpeedLimitsResponse, String> {
    client.set_speed_limit(service_client::SpeedLimit { app_id, group_id: None, upload_bps, download_bps }).await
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
async fn get_alerts(
    client: State<'_, NettleClient>,
    since: Option<i64>,
    unread: Option<bool>,
    kind: Option<String>,
    limit: Option<usize>,
) -> Result<AlertsResponse, String> {
    client.get_alerts(since, unread, kind, limit).await
}

#[tauri::command]
async fn mark_alert_read(client: State<'_, NettleClient>, id: i64) -> Result<(), String> {
    client.mark_alert_read(id).await
}

#[tauri::command]
async fn dismiss_alert(client: State<'_, NettleClient>, id: i64) -> Result<(), String> {
    client.dismiss_alert(id).await
}

#[tauri::command]
async fn set_app_muted(
    client: State<'_, NettleClient>,
    app_id: i64,
    muted: bool,
) -> Result<(), String> {
    client.set_app_muted(app_id, muted).await
}

#[tauri::command]
async fn get_muted_apps(client: State<'_, NettleClient>) -> Result<Vec<AppAlertPrefRow>, String> {
    client.get_muted_apps().await
}

#[tauri::command]
async fn get_alert_settings(client: State<'_, NettleClient>) -> Result<AlertSettings, String> {
    client.get_alert_settings().await
}

#[tauri::command]
async fn save_alert_settings(
    client: State<'_, NettleClient>,
    settings: AlertSettings,
) -> Result<AlertSettings, String> {
    client.save_alert_settings(&settings).await
}

#[tauri::command]
async fn get_data_plan(
    client: State<'_, NettleClient>,
) -> Result<service_client::DataPlanStatus, String> {
    client.get_data_plan().await
}

#[tauri::command]
async fn save_data_plan(
    client: State<'_, NettleClient>,
    config: service_client::DataPlanConfig,
) -> Result<service_client::DataPlanStatus, String> {
    client.save_data_plan(&config).await
}

#[tauri::command]
async fn reset_data_plan(
    client: State<'_, NettleClient>,
) -> Result<service_client::DataPlanStatus, String> {
    client.reset_data_plan().await
}

#[tauri::command]
async fn reset_learning(client: State<'_, NettleClient>) -> Result<(), String> {
    client.reset_learning().await
}

#[tauri::command]
async fn record_ui_seen(
    client: State<'_, NettleClient>,
    record_only: bool,
) -> Result<Option<AwaySummary>, String> {
    client.record_ui_seen(record_only).await
}

#[tauri::command]
fn get_autostart_enabled(app: AppHandle) -> bool {
    app.autolaunch().is_enabled().unwrap_or(false)
}

#[tauri::command]
fn set_autostart_enabled(app: AppHandle, enabled: bool) -> Result<bool, String> {
    let mgr = app.autolaunch();
    if enabled {
        mgr.enable().map_err(|e| format!("Failed to enable autostart: {e}"))?;
    } else {
        mgr.disable().map_err(|e| format!("Failed to disable autostart: {e}"))?;
    }
    Ok(mgr.is_enabled().unwrap_or(enabled))
}

#[tauri::command]
async fn get_firewall_status(client: State<'_, NettleClient>) -> Result<FirewallStatus, String> {
    client.get_firewall_status().await
}

#[tauri::command]
async fn get_firewall_rules(client: State<'_, NettleClient>) -> Result<Vec<FwRuleRow>, String> {
    client.get_firewall_rules().await
}

#[tauri::command]
async fn get_related_apps(
    client: State<'_, NettleClient>,
    app_id: i64,
) -> Result<Vec<service_client::RelatedAppExe>, String> {
    client.get_related_apps(app_id).await
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn create_firewall_rule(
    client: State<'_, NettleClient>,
    app_id: i64,
    exe_path: Option<String>,
    app_name: Option<String>,
    direction: String,
    action: String,
    duration: serde_json::Value,
    source: Option<String>,
) -> Result<service_client::CreateRuleResult, String> {
    client
        .create_firewall_rule(
            app_id,
            exe_path.as_deref(),
            app_name.as_deref(),
            &direction,
            &action,
            duration,
            source.as_deref().unwrap_or("user"),
        )
        .await
}

#[tauri::command]
async fn set_firewall_rule_enabled(
    client: State<'_, NettleClient>,
    id: i64,
    enabled: bool,
) -> Result<FwRuleRow, String> {
    client.set_firewall_rule_enabled(id, enabled).await
}

#[tauri::command]
async fn delete_firewall_rule(client: State<'_, NettleClient>, id: i64) -> Result<(), String> {
    client.delete_firewall_rule(id).await
}

#[tauri::command]
async fn adopt_drift_rule(
    client: State<'_, NettleClient>,
    win_rule_name: String,
) -> Result<(), String> {
    client.adopt_drift_rule(&win_rule_name).await
}

#[tauri::command]
async fn remove_drift_rule(
    client: State<'_, NettleClient>,
    win_rule_name: String,
) -> Result<(), String> {
    client.remove_drift_rule(&win_rule_name).await
}

#[tauri::command]
async fn panic_firewall(client: State<'_, NettleClient>) -> Result<usize, String> {
    client.panic_firewall().await
}

#[tauri::command]
async fn get_firewall_log(client: State<'_, NettleClient>) -> Result<Vec<FwLogRow>, String> {
    client.get_firewall_log().await
}

#[tauri::command]
fn start_local_service() -> Result<String, String> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::ShellExecuteW;
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    #[cfg(feature = "portable")]
    let (exe, args) = (
        std::env::current_exe().map_err(|e| e.to_string())?.to_string_lossy().into_owned(),
        format!("--monitor-parent {}", std::process::id()),
    );
    #[cfg(not(feature = "portable"))]
    let svc_installed = std::process::Command::new("sc")
        .args(["query", "Nettle"])
        .output()
        .is_ok_and(|o| o.status.success());

    #[cfg(not(feature = "portable"))]
    let (exe, args) = if svc_installed {
        ("sc.exe".to_string(), "start Nettle".to_string())
    } else {
        let sibling = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(|d| d.join("nettle-service.exe")))
            .filter(|p| p.exists())
            .or_else(|| {
                let pf = std::path::PathBuf::from(r"C:\Program Files\Nettle\nettle-service.exe");
                pf.exists().then_some(pf)
            })
            .ok_or_else(|| {
                "Could not find nettle-service.exe next to ui.exe or in C:\\Program Files\\Nettle."
                    .to_string()
            })?;
        (sibling.to_string_lossy().to_string(), "run-console".to_string())
    };

    let verb_w = to_wide("runas");
    let exe_w = to_wide(&exe);
    let args_w = to_wide(&args);

    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(exe_w.as_ptr()),
            PCWSTR(args_w.as_ptr()),
            None,
            SW_HIDE,
        )
    };
    if (res.0 as isize) <= 32 {
        return Err(format!(
            "Elevation was cancelled or failed (ShellExecuteW code {}).",
            res.0 as isize
        ));
    }
    #[cfg(feature = "portable")]
    return Ok("Starting portable monitoring…".into());
    #[cfg(not(feature = "portable"))]
    Ok(if svc_installed {
        "Starting Nettle service...".to_string()
    } else {
        "Launched nettle-service.exe in background...".to_string()
    })
}

#[tauri::command]
async fn get_app_icon(exe_path: String) -> Option<String> {
    tokio::task::spawn_blocking(move || icons::get_app_icon_data_uri(&exe_path))
        .await
        .ok()
        .flatten()
}

#[tauri::command]
async fn open_settings_window(app: AppHandle, section: String) -> Result<(), String> {
    let section = match section.as_str() {
        "alerts" | "data-plan" | "updates" => section.as_str(),
        _ => "general",
    };
    let center_over_main = |win: &tauri::WebviewWindow| -> tauri::Result<()> {
        let Some(main) = app.get_webview_window("main") else { return win.center(); };
        if !main.is_visible()? || main.is_minimized()? { return win.center(); }
        let origin = main.outer_position()?;
        let main_size = main.outer_size()?;
        let settings_size = win.outer_size()?;
        win.set_position(tauri::PhysicalPosition::new(
            origin.x + (main_size.width as i32 - settings_size.width as i32) / 2,
            origin.y + (main_size.height as i32 - settings_size.height as i32) / 2,
        ))
    };
    if let Some(win) = app.get_webview_window("settings") {
        win.unminimize().map_err(|e| e.to_string())?;
        center_over_main(&win).map_err(|e| e.to_string())?;
        // A newly created window stays hidden until its UI has rendered.
        if win.is_visible().map_err(|e| e.to_string())? {
            win.set_focus().map_err(|e| e.to_string())?;
        }
        win.emit("nettle:settings-section", section).map_err(|e| e.to_string())?;
        return Ok(());
    }
    let url = format!("settings.html?section={section}");
    let background = if load_settings().theme == ThemeMode::Light {
        tauri::window::Color(239, 245, 241, 255)
    } else {
        tauri::window::Color(17, 26, 22, 255)
    };
    let win = tauri::WebviewWindowBuilder::new(&app, "settings", tauri::WebviewUrl::App(url.into()))
        .title("Nettle Settings")
        .inner_size(690.0, 480.0)
        .min_inner_size(600.0, 400.0)
        .decorations(false)
        .shadow(false)
        .background_color(background)
        .visible(false)
        .build()
        .map_err(|e| e.to_string())?;
    center_over_main(&win).map_err(|e| e.to_string())?;
    Ok(())
}

#[tauri::command]
fn settings_ui_ready(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != "settings" {
        return Err("Only the settings window can signal readiness".into());
    }
    window.show().map_err(|e| e.to_string())?;
    window.set_focus().map_err(|e| e.to_string())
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
    let _ = app.emit("nettle:ui-settings-changed", &settings);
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
        let _ = popup.close();
    }
    ensure_main_window(&app, &flags.window_active);
}

pub fn ensure_main_window(app: &AppHandle, window_active: &AtomicBool) -> bool {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.show();
        let _ = win.unminimize();
        let _ = win.set_focus();
        window_active.store(true, Ordering::SeqCst);
        let _ = app.emit("nettle:window-active", true);
        return false;
    }

    if let Ok(win) = tauri::WebviewWindowBuilder::new(
        app,
        "main",
        tauri::WebviewUrl::App("index.html".into()),
    )
    .title("Nettle")
    .inner_size(980.0, 640.0)
    .resizable(false)
    .maximizable(false)
    .decorations(false)
    .shadow(false)
    .center()
    .build()
    {
        let initial = load_settings();
        if initial.window_vibrancy {
            let dark = initial.theme != ThemeMode::Light;
            apply_window_vibrancy(&win, true, dark);
        }
        let _ = win.set_focus();
        window_active.store(true, Ordering::SeqCst);
        let _ = app.emit("nettle:window-active", true);
        return true;
    }
    false
}

#[tauri::command]
fn hide_alert_toast(app: AppHandle) {
    if let Some(toast) = app.get_webview_window("alert-toast") {
        let _ = toast.close();
    }
}

#[tauri::command]
fn open_notification_settings(app: AppHandle, flags: State<'_, RuntimeFlags>) {
    if let Some(toast) = app.get_webview_window("alert-toast") {
        let _ = toast.close();
    }
    if let Some(popup) = app.get_webview_window("tray-popup") {
        let _ = popup.close();
    }
    let freshly_created = ensure_main_window(&app, &flags.window_active);
    if freshly_created {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            let _ = handle.emit("nettle:open-notification-settings", ());
        });
    } else {
        let _ = app.emit("nettle:open-notification-settings", ());
    }
}

#[tauri::command]
fn open_alert_from_toast(app: AppHandle, flags: State<'_, RuntimeFlags>, alert_id: Option<i64>) {
    if let Some(toast) = app.get_webview_window("alert-toast") {
        let _ = toast.close();
    }
    if let Some(popup) = app.get_webview_window("tray-popup") {
        let _ = popup.close();
    }
    let freshly_created = ensure_main_window(&app, &flags.window_active);
    if freshly_created {
        let handle = app.clone();
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_millis(600)).await;
            let _ = handle.emit("nettle:open-alert", alert_id);
        });
    } else {
        let _ = app.emit("nettle:open-alert", alert_id);
    }
}

#[tauri::command]
async fn check_for_updates() -> Result<updater::UpdateCheckResult, String> {
    updater::check_for_updates().await
}

#[tauri::command]
async fn download_and_install_update(
    app: AppHandle,
    download_url: String,
    asset_name: String,
    sha256sums_url: Option<String>,
) -> Result<(), String> {
    updater::download_and_install_update(app, download_url, asset_name, sha256sums_url).await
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
        .plugin(tauri_plugin_notification::init())
        .plugin(
            tauri_plugin_autostart::Builder::new()
                .args(["--hidden"])
                .build(),
        )
        .manage(NettleClient::new())
        .manage(RuntimeFlags {
            window_active: Arc::clone(&window_active),
        })
        .setup(move |app| {
            let initial = load_settings();
            let start_hidden = std::env::args().any(|a| a == "--hidden");
            if let Some(win) = app.get_webview_window("main") {
                if initial.window_vibrancy {
                    let dark = initial.theme != ThemeMode::Light;
                    apply_window_vibrancy(&win, true, dark);
                }
                if start_hidden {
                    let _ = win.close();
                    active_setup.store(false, Ordering::SeqCst);
                }
            }
            tray::setup_tray(app.handle(), Arc::clone(&paused_setup), Arc::clone(&active_setup))?;
            spawn_live_ws_loop(app.handle().clone(), paused_setup, active_setup);
            spawn_alerts_ws_loop(app.handle().clone());
            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() == "main" {
                match event {
                    WindowEvent::CloseRequested { .. } => {
                        // Allow the main WebView2 window to close & destroy completely to free RAM;
                        // the tray app stays alive via RunEvent::ExitRequested below.
                        active_events.store(false, Ordering::SeqCst);
                        let _ = window.app_handle().emit("nettle:window-active", false);
                        let handle = window.app_handle().clone();
                        tauri::async_runtime::spawn(async move {
                            let client = handle.state::<NettleClient>();
                            let _ = client.record_ui_seen(true).await;
                        });
                    }
                    WindowEvent::Focused(true) => {
                        let handle = window.app_handle().clone();
                        tauri::async_runtime::spawn(async move {
                            let client = handle.state::<NettleClient>();
                            if let Ok(Some(summary)) = client.record_ui_seen(false).await {
                                let _ = handle.emit("nettle:away-summary", summary);
                            }
                        });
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
                let _ = window.close();
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_speed_limits,
            set_speed_limit,
            get_speed_group_related,
            set_speed_group,
            get_service_status,
            get_apps,
            get_usage,
            get_connections,
            get_app_domains,
            get_groups,
            get_enrichment_status,
            get_alerts,
            mark_alert_read,
            dismiss_alert,
            set_app_muted,
            get_muted_apps,
            get_alert_settings,
            save_alert_settings,
            get_data_plan,
            save_data_plan,
            reset_data_plan,
            reset_learning,
            record_ui_seen,
            get_autostart_enabled,
            set_autostart_enabled,
            get_firewall_status,
            get_firewall_rules,
            get_related_apps,
            create_firewall_rule,
            set_firewall_rule_enabled,
            delete_firewall_rule,
            adopt_drift_rule,
            remove_drift_rule,
            panic_firewall,
            get_firewall_log,
            start_local_service,
            get_app_icon,
            open_settings_window,
            settings_ui_ready,
            get_ui_settings,
            save_ui_settings,
            get_os_reduce_transparency,
            is_demo_mode,
            open_main_window,
            hide_alert_toast,
            open_notification_settings,
            open_alert_from_toast,
            check_for_updates,
            download_and_install_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|_app, event| {
            if let tauri::RunEvent::ExitRequested { api, code, .. } = event {
                // Only exit when explicitly requested via app.exit(0) (e.g. tray "Quit UI").
                if code.is_none() {
                    api.prevent_exit();
                }
            }
        });
}
