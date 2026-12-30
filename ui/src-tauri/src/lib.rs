// SPDX-License-Identifier: GPL-3.0-or-later

mod ask_popup;
mod demo;
mod export;
mod game_candidates;
mod icons;
mod lock;
mod opening;
#[cfg(feature = "reopen-probe")]
mod opening_probe;
mod remote;
mod report;
mod service_client;
#[cfg(feature = "devices-preview")]
mod device_preview;
mod settings;
mod tray;
mod updater;
mod wake;
mod window_state;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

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

#[derive(Default)]
struct SettingsWindowState {
    creation: Mutex<()>,
    ready: AtomicBool,
    pending_section: Mutex<Option<String>>,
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
async fn get_computer_limit(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_computer_limit().await
}

#[tauri::command]
async fn set_computer_limit(client: State<'_, NettleClient>, download_bps: Option<u64>, upload_bps: Option<u64>) -> Result<serde_json::Value, String> {
    client.set_computer_limit(download_bps, upload_bps).await
}

#[tauri::command]
async fn get_auto_rules(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_auto_rules().await
}

#[tauri::command]
async fn save_auto_rule(client: State<'_, NettleClient>, rule: serde_json::Value) -> Result<serde_json::Value, String> {
    client.save_auto_rule(&rule).await
}

#[tauri::command]
async fn delete_auto_rule(client: State<'_, NettleClient>, id: i64) -> Result<serde_json::Value, String> {
    client.delete_auto_rule(id).await
}

#[tauri::command]
async fn get_countries(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_protection("countries").await
}

#[tauri::command]
async fn set_countries(client: State<'_, NettleClient>, enabled: bool, codes: Vec<String>, except_apps: Vec<String>) -> Result<serde_json::Value, String> {
    client.set_protection("countries", serde_json::json!({ "enabled": enabled, "codes": codes, "except_apps": except_apps })).await
}

static GAMING_REQUEST: AtomicBool = AtomicBool::new(false);

fn gaming_marker() -> std::path::PathBuf {
    settings::settings_file_path().with_file_name("gaming-setup-v1")
}

#[tauri::command]
fn gaming_setup_needed() -> bool {
    !gaming_marker().is_file()
}

#[tauri::command]
fn take_gaming_request() -> bool {
    GAMING_REQUEST.swap(false, Ordering::SeqCst)
}

#[tauri::command]
fn finish_gaming_setup() -> Result<(), String> {
    let path = gaming_marker();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    std::fs::write(path, b"1").map_err(|e| e.to_string())
}

#[tauri::command]
async fn discover_games() -> Result<Vec<String>, String> {
    tauri::async_runtime::spawn_blocking(game_candidates::discover).await.map_err(|e| e.to_string())
}

#[tauri::command]
async fn get_modes(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    if demo::is_demo_mode() {
        return Err("Modes and priorities require a connected Windows service.".into());
    }
    client.get_protection("modes").await
}

#[tauri::command]
async fn save_mode(client: State<'_, NettleClient>, body: serde_json::Value) -> Result<serde_json::Value, String> {
    if demo::is_demo_mode() {
        return Err("Modes and priorities require a connected Windows service.".into());
    }
    client.set_protection("modes", body).await
}

#[tauri::command]
async fn start_mode(client: State<'_, NettleClient>, body: serde_json::Value) -> Result<serde_json::Value, String> {
    if demo::is_demo_mode() {
        return Err("Modes and priorities require a connected Windows service.".into());
    }
    client.mode_action("start", body).await
}

#[tauri::command]
async fn normal_mode(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    if demo::is_demo_mode() {
        return Err("Modes require a connected Windows service.".into());
    }
    client.mode_action("normal", serde_json::json!({})).await
}

#[tauri::command]
async fn stop_mode(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    if demo::is_demo_mode() {
        return Err("Modes and priorities require a connected Windows service.".into());
    }
    client.mode_action("stop", serde_json::json!({})).await
}

#[tauri::command]
async fn get_priorities(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    if demo::is_demo_mode() {
        return Err("Modes and priorities require a connected Windows service.".into());
    }
    client.get_protection("priorities").await
}

#[tauri::command]
async fn set_priorities(client: State<'_, NettleClient>, body: serde_json::Value) -> Result<serde_json::Value, String> {
    if demo::is_demo_mode() {
        return Err("Modes and priorities require a connected Windows service.".into());
    }
    client.set_protection("priorities", body).await
}

#[tauri::command]
async fn get_ask(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_protection("ask").await
}

#[tauri::command]
async fn set_ask(client: State<'_, NettleClient>, mode: String) -> Result<serde_json::Value, String> {
    client.set_protection("ask", serde_json::json!({ "mode": mode })).await
}

/// `for`: always or restart.
#[tauri::command]
async fn answer_ask(client: State<'_, NettleClient>, path: String, allow: bool, r#for: String) -> Result<serde_json::Value, String> {
    client.ask_action("answer", serde_json::json!({ "path": path, "allow": allow, "for": r#for })).await
}

#[tauri::command]
async fn forget_ask(client: State<'_, NettleClient>, path: String) -> Result<serde_json::Value, String> {
    client.ask_action("forget", serde_json::json!({ "path": path })).await
}

#[tauri::command]
async fn get_vpn_guard(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_protection("vpn-guard").await
}

#[tauri::command]
async fn set_vpn_guard(client: State<'_, NettleClient>, enabled: bool, adapter: String, programs: Vec<String>, allow_lan: bool) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({ "enabled": enabled, "adapter": adapter, "programs": programs, "allow_lan": allow_lan });
    client.set_protection("vpn-guard", body).await
}

#[tauri::command]
async fn get_sites(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_protection("sites").await
}

/// `lists`: the ids of the block lists that are on.
#[tauri::command]
async fn set_sites(client: State<'_, NettleClient>, enabled: bool, blocked: Vec<String>, allowed: Vec<String>, lists: Vec<String>, block_encrypted_dns: bool) -> Result<serde_json::Value, String> {
    let body = serde_json::json!({ "enabled": enabled, "blocked": blocked, "allowed": allowed, "lists": lists, "block_encrypted_dns": block_encrypted_dns });
    client.set_protection("sites", body).await
}

#[tauri::command]
async fn check_site(client: State<'_, NettleClient>, name: String) -> Result<serde_json::Value, String> {
    client.check_site(&name).await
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
async fn device_request(client: State<'_, NettleClient>, action: String, body: serde_json::Value) -> Result<serde_json::Value, String> {
    #[cfg(feature = "devices-preview")]
    {
        let _ = client;
        tokio::task::spawn_blocking(move || device_preview::request(&action, body))
            .await.map_err(|e| e.to_string())?
    }
    #[cfg(not(feature = "devices-preview"))]
    { client.device_request(&action, body).await }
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
async fn get_firewall_presets(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_firewall_presets().await
}

#[tauri::command]
async fn set_firewall_preset(client: State<'_, NettleClient>, id: String, enabled: bool) -> Result<(), String> {
    client.set_firewall_preset(&id, enabled).await
}

#[tauri::command]
async fn get_firewall_policy_check(client: State<'_, NettleClient>) -> Result<serde_json::Value, String> {
    client.get_firewall_policy_check().await
}

/// While the installed service runs, a standalone copy can only show that service's data:
/// they share a port, and the service takes changes only from the installed app.
#[tauri::command]
fn installed_service_running() -> bool {
    #[cfg(feature = "portable")]
    return nettle_service::service_scm::is_installed_service_running();
    #[cfg(not(feature = "portable"))]
    false
}

#[tauri::command]
fn start_local_service(replace_installed: Option<bool>) -> Result<String, String> {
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
        format!(
            "--monitor-parent {}{}",
            std::process::id(),
            if replace_installed == Some(true) { " --replace-installed" } else { "" }
        ),
    );
    #[cfg(not(feature = "portable"))]
    let _ = replace_installed;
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

fn center_settings(app: &AppHandle, win: &tauri::WebviewWindow) -> tauri::Result<()> {
    let Some(main) = app.get_webview_window("main") else { return win.center(); };
    if !main.is_visible()? || main.is_minimized()? { return win.center(); }
    let origin = main.outer_position()?;
    let main_size = main.outer_size()?;
    let settings_size = win.outer_size()?;
    win.set_position(tauri::PhysicalPosition::new(
        origin.x + (main_size.width as i32 - settings_size.width as i32) / 2,
        origin.y + (main_size.height as i32 - settings_size.height as i32) / 2,
    ))
}

fn main_background(light: bool) -> tauri::window::Color {
    if light {
        tauri::window::Color(233, 240, 236, 255)
    } else {
        tauri::window::Color(18, 26, 22, 255)
    }
}

// Shown until the settings page paints, so it must match the resolved theme.
fn settings_background(theme: &ThemeMode) -> tauri::window::Color {
    if settings::light_window_theme(theme) {
        tauri::window::Color(239, 245, 241, 255)
    } else {
        tauri::window::Color(17, 26, 22, 255)
    }
}

// WebView2 is initialized offscreen once, then reused when Settings is opened.
fn prepare_settings_window(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<SettingsWindowState>();
    let _creation = state.creation.lock().map_err(|e| e.to_string())?;
    if app.get_webview_window("settings").is_some() {
        return Ok(());
    }
    state.ready.store(false, Ordering::SeqCst);
    let background = settings_background(&load_settings().theme);
    let win = tauri::WebviewWindowBuilder::new(app, "settings", tauri::WebviewUrl::App("settings.html".into()))
        .title("Nettle Settings")
        .inner_size(690.0, 480.0)
        .min_inner_size(600.0, 400.0)
        .decorations(false)
        .shadow(true)
        .background_color(background)
        .visible(false)
        .build()
        .map_err(|e| e.to_string())?;
    center_settings(app, &win).map_err(|e| e.to_string())?;
    Ok(())
}

fn show_pending_settings(app: &AppHandle) -> Result<(), String> {
    let state = app.state::<SettingsWindowState>();
    if !state.ready.load(Ordering::SeqCst) {
        return Ok(());
    }
    let section = state.pending_section.lock().map_err(|e| e.to_string())?.take();
    if let Some(section) = section {
        let win = app.get_webview_window("settings").ok_or("Settings window unavailable")?;
        center_settings(app, &win).map_err(|e| e.to_string())?;
        win.emit("nettle:settings-section", section).map_err(|e| e.to_string())?;
        win.show().map_err(|e| e.to_string())?;
        win.unminimize().map_err(|e| e.to_string())?;
        win.set_focus().map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
async fn open_settings_window(app: AppHandle, state: State<'_, SettingsWindowState>, section: String) -> Result<(), String> {
    let section = match section.as_str() {
        "alerts" | "data-plan" | "updates" => section,
        _ => "general".to_string(),
    };
    *state.pending_section.lock().map_err(|e| e.to_string())? = Some(section);
    prepare_settings_window(&app)?;
    show_pending_settings(&app)
}

#[tauri::command]
fn settings_ui_ready(window: tauri::WebviewWindow) -> Result<(), String> {
    if window.label() != "settings" {
        return Err("Only the settings window can signal readiness".into());
    }
    let app = window.app_handle();
    app.state::<SettingsWindowState>().ready.store(true, Ordering::SeqCst);
    show_pending_settings(app)
}

#[tauri::command]
fn get_ui_settings() -> UiSettings {
    load_settings()
}

#[tauri::command]
async fn save_ui_settings(app: AppHandle, client: tauri::State<'_, NettleClient>, settings: UiSettings, is_dark: bool) -> Result<(), String> {
    if let Some(wanted) = settings::wanted_enrichment(&settings) {
        client.save_enrichment(&wanted).await.map_err(|e| format!("Privacy setting not changed: {e}"))?;
    }
    save_settings(&settings)?;
    update_window_appearance(&app, &settings, is_dark);
    let _ = app.emit("nettle:ui-settings-changed", &settings);
    Ok(())
}

fn update_window_appearance(app: &AppHandle, settings: &UiSettings, is_dark: bool) {
    if let Some(win) = app.get_webview_window("main") {
        let _ = win.set_background_color(Some(main_background(!is_dark)));
        apply_window_vibrancy(&win, settings.window_vibrancy, is_dark);
    }
    if let Some(win) = app.get_webview_window("settings") {
        let _ = win.set_background_color(Some(settings_background(&settings.theme)));
    }
}

#[tauri::command]
fn get_os_reduce_transparency() -> bool {
    detect_os_reduce_transparency()
}

#[tauri::command]
fn is_demo_mode() -> bool {
    demo::is_demo_mode()
}

// Older WebView2 runtimes may not expose ICoreWebView2_19. Leave their
// default memory policy intact if the interface is unavailable.
fn set_main_webview_memory_target(window: &tauri::WebviewWindow, active: bool) {
    #[cfg(windows)]
    {
        use webview2_com::Microsoft::Web::WebView2::Win32::{
            ICoreWebView2_19, COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW,
            COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL,
        };
        use windows::core::Interface;
        let _ = window.with_webview(move |view| unsafe {
            if let Ok(core) = view.controller().CoreWebView2()
                && let Ok(memory) = core.cast::<ICoreWebView2_19>()
            {
                let target = if active {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_NORMAL
                } else {
                    COREWEBVIEW2_MEMORY_USAGE_TARGET_LEVEL_LOW
                };
                let _ = memory.SetMemoryUsageTargetLevel(target);
            }
        });
    }
    #[cfg(not(windows))]
    let _ = (window, active);
}

pub fn ensure_main_window(app: &AppHandle, window_active: &AtomicBool) -> bool {
    if let Some(win) = app.get_webview_window("main") {
        if opening::PENDING_SHOW.load(Ordering::SeqCst) { return false; }
        let _ = win.unminimize();
        let _ = win.show();
        set_main_webview_memory_target(&win, true);
        let _ = win.set_focus();
        window_active.store(true, Ordering::SeqCst);
        let _ = app.emit("nettle:window-active", true);
        return false;
    }

    // Closing the main window releases its WebView. Recreate it only when absent,
    // and never race another tray or notification request to create it.
    static CREATING_MAIN: AtomicBool = AtomicBool::new(false);
    if CREATING_MAIN.swap(true, Ordering::SeqCst) {
        return false;
    }
    struct CreationGuard;
    impl Drop for CreationGuard {
        fn drop(&mut self) {
            CREATING_MAIN.store(false, Ordering::SeqCst);
        }
    }
    let _creation = CreationGuard;
    if let Some(win) = app.get_webview_window("main") {
        if opening::PENDING_SHOW.load(Ordering::SeqCst) { return false; }
        let _ = win.unminimize();
        let _ = win.show();
        set_main_webview_memory_target(&win, true);
        let _ = win.set_focus();
        window_active.store(true, Ordering::SeqCst);
        let _ = app.emit("nettle:window-active", true);
        return false;
    }

    let initial = load_settings();
    let light = settings::light_window_theme(&initial.theme);
    let background = main_background(light);
    let generation = opening::begin_pending();
    opening::mark("native_build_start", None);
    // Keep System distinct from the current colour so reopening never caches it as an override.
    let mode = match initial.theme {
        ThemeMode::System => "system",
        ThemeMode::Light => "light",
        ThemeMode::Dark => "dark",
    };
    let url = format!("index.html?openingTheme={mode}");
    if let Ok(win) = tauri::WebviewWindowBuilder::new(
        app,
        "main",
        tauri::WebviewUrl::App(url.into()),
    )
    .title("Nettle")
    .inner_size(window_state::SIZE.0, window_state::SIZE.1)
    .min_inner_size(window_state::MIN_SIZE.0, window_state::MIN_SIZE.1)
    .decorations(false)
    .shadow(false)
    .background_color(background)
    .visible(false)
    .build()
    {
        opening::mark("native_build_returned", None);
        window_state::restore(&win);
        if initial.window_vibrancy {
            apply_window_vibrancy(&win, true, !light);
        }
        // A failed navigation must never leave the window permanently hidden.
        tauri::async_runtime::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            if opening::is_current(generation) { opening::show_pending(&win); }
        });
        return true;
    }
    opening::PENDING_SHOW.store(false, Ordering::SeqCst);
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
        .manage(SettingsWindowState::default())
        .manage(ask_popup::AskPopup::default())
        .manage(remote::Remote::new(
            settings::settings_file_path().with_file_name(""),
            &std::env::var("COMPUTERNAME").unwrap_or_default(),
            Arc::new(NettleClient::new()),
            remote::Options::default(),
        ))
        .setup(move |app| {
            let initial = load_settings();
            let start_hidden = std::env::args().any(|a| a == "--hidden");
            if let Some(win) = app.get_webview_window("main") {
                let light = settings::light_window_theme(&initial.theme);
                let _ = win.set_background_color(Some(main_background(light)));
                if initial.window_vibrancy {
                    apply_window_vibrancy(&win, true, !light);
                }
                if start_hidden {
                    let _ = win.close();
                    active_setup.store(false, Ordering::SeqCst);
                } else {
                    window_state::restore(&win);
                    let _ = win.show();
                    let _ = win.set_focus();
                    window_state::shown(&win);
                }
            }
            tray::setup_tray(app.handle(), Arc::clone(&paused_setup), Arc::clone(&active_setup))?;
            if !start_hidden {
                let handle = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    if handle.get_webview_window("main").is_some() {
                        let _ = prepare_settings_window(&handle);
                    }
                });
            }
            let handle = app.handle().clone();
            let _ = app.state::<NettleClient>().on_locked.set(Box::new(move || {
                // The window whose button was refused asks for permission.
                let settings = handle.get_webview_window("settings").is_some_and(|w| w.is_focused().unwrap_or(false));
                let _ = handle.emit("nettle:locked", if settings { "settings" } else { "main" });
            }));
            wake::start(app.handle().clone(), Arc::clone(&active_setup));
            spawn_live_ws_loop(app.handle().clone(), paused_setup, active_setup);
            spawn_alerts_ws_loop(app.handle().clone());
            let handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                let remote = handle.state::<Arc<remote::Remote>>().inner().clone();
                remote.start(Box::new(move |event, payload| { let _ = handle.emit(event, payload); })).await;
            });
            #[cfg(feature = "reopen-probe")]
            opening_probe::start(app.handle().clone());
            Ok(())
        })
        .on_window_event(move |window, event| {
            if window.label() == "main" {
                match event {
                    WindowEvent::ThemeChanged(_) => {
                        let current = load_settings();
                        if current.theme == ThemeMode::System {
                            let dark = !settings::light_window_theme(&current.theme);
                            update_window_appearance(window.app_handle(), &current, dark);
                        }
                    }
                    WindowEvent::CloseRequested { .. } => {
                        opening::closed();
                        window_state::closing(window.app_handle());
                        // Allow the main WebView2 window to close & destroy completely to free RAM;
                        // the tray app stays alive via RunEvent::ExitRequested below.
                        active_events.store(false, Ordering::SeqCst);
                        if let Some(settings) = window.app_handle().get_webview_window("settings") {
                            let _ = settings.destroy();
                            window.app_handle().state::<SettingsWindowState>().ready.store(false, Ordering::SeqCst);
                        }
                        let _ = window.app_handle().emit("nettle:window-active", false);
                        let handle = window.app_handle().clone();
                        tauri::async_runtime::spawn(async move {
                            let client = handle.state::<NettleClient>();
                            let _ = client.record_ui_seen(true).await;
                        });
                        // Nobody looks at the other devices now. PCs that look at this one stay connected.
                        let remote = window.app_handle().state::<Arc<remote::Remote>>().inner().clone();
                        tauri::async_runtime::spawn(async move {
                            remote.disconnect_all().await;
                        });
                    }
                    WindowEvent::Focused(true) => {
                        wake::focused(window.app_handle(), &active_events);
                        let handle = window.app_handle().clone();
                        tauri::async_runtime::spawn(async move {
                            let client = handle.state::<NettleClient>();
                            if let Ok(Some(summary)) = client.record_ui_seen(false).await {
                                let _ = handle.emit("nettle:away-summary", summary);
                            }
                        });
                    }
                    WindowEvent::Resized(_) => window_state::resized(window, &active_events),
                    WindowEvent::Moved(_) => window_state::changed(window.app_handle()),
                    _ => {}
                }
            } else if window.label() == "settings" {
                match event {
                    WindowEvent::CloseRequested { api, .. } => {
                        api.prevent_close();
                        if let Some(settings) = window.app_handle().get_webview_window("settings") {
                            // Keep its memory resident: trimming it leaves a blank window on reopen.
                            let _ = settings.hide();
                            let _ = settings.emit("nettle:settings-hidden", ());
                        }
                    }
                    WindowEvent::Destroyed => {
                        window.app_handle().state::<SettingsWindowState>().ready.store(false, Ordering::SeqCst);
                    }
                    _ => {}
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            wake::wake_ack,
            opening::opening_shell_ready,
            opening::opening_milestone,
            export::export_csv,
            export::show_export,
            report::problem_report,
            get_speed_limits,
            set_speed_limit,
            get_computer_limit,
            set_computer_limit,
            get_auto_rules,
            save_auto_rule,
            delete_auto_rule,
            get_countries,
            set_countries,
            get_modes,
            gaming_setup_needed,
            take_gaming_request,
            finish_gaming_setup,
            discover_games,
            save_mode,
            start_mode,
            stop_mode,
            normal_mode,
            get_priorities,
            set_priorities,
            get_ask,
            set_ask,
            answer_ask,
            forget_ask,
            get_vpn_guard,
            set_vpn_guard,
            get_sites,
            set_sites,
            check_site,
            ask_popup::ask_popup_later,
            ask_popup::ask_popup_close,
            ask_popup::ask_popup_open_nettle,
            ask_popup::take_pending_protection,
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
            device_request,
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
            installed_service_running,
            get_firewall_presets,
            set_firewall_preset,
            get_firewall_policy_check,
            start_local_service,
            get_app_icon,
            open_settings_window,
            settings_ui_ready,
            get_ui_settings,
            save_ui_settings,
            get_os_reduce_transparency,
            is_demo_mode,
            hide_alert_toast,
            open_notification_settings,
            open_alert_from_toast,
            check_for_updates,
            download_and_install_update,
            remote::commands::remote_list,
            remote::commands::remote_add_server,
            remote::commands::remote_update_server,
            remote::commands::remote_rename,
            remote::commands::remote_remove,
            remote::commands::remote_connect,
            remote::commands::remote_disconnect,
            remote::commands::remote_request,
            remote::commands::remote_host_keys,
            remote::commands::remote_icon,
            remote::commands::remote_trust_host,
            remote::commands::remote_find_pcs,
            remote::commands::remote_pair,
            remote::commands::remote_host_status,
            remote::commands::remote_host_enable,
            remote::commands::remote_host_start_pairing,
            remote::commands::remote_host_stop_pairing,
            remote::commands::remote_host_answer,
            remote::commands::remote_host_set_access,
            remote::commands::remote_host_forget,
            remote::commands::remote_lock_status,
            remote::commands::remote_lock_request,
            remote::commands::remote_lock_passcode,
            remote::commands::remote_lock_off,
            lock::lock_status,
            lock::lock_open,
            lock::lock_close,
            lock::lock_remove,
            lock::lock_set_passcode,
            lock::lock_as_admin,
            lock::lock_answer,
        ])
        .build(tauri::generate_context!())
        .expect("error while building tauri application")
        .run(|app, event| match event {
            tauri::RunEvent::ExitRequested { api, code, .. } => {
                // Only exit when explicitly requested via app.exit(0) (e.g. tray "Quit UI").
                if code.is_none() {
                    api.prevent_exit();
                } else {
                    window_state::save(app);
                }
            }
            tauri::RunEvent::Exit => {
                let remote = app.state::<Arc<remote::Remote>>().inner().clone();
                tauri::async_runtime::block_on(async move {
                    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), remote.stop()).await;
                });
            }
            _ => {}
        });
}
