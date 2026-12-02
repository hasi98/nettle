// SPDX-License-Identifier: GPL-3.0-or-later

mod service_client;

use service_client::{
    spawn_live_ws_loop, AppSummary, NettleClient, ServiceStatus, UsageResponse,
};
use tauri::State;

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

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .manage(NettleClient::new())
        .setup(|app| {
            spawn_live_ws_loop(app.handle().clone());
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            get_service_status,
            get_apps,
            get_usage
        ])
        .run(tauri::generate_context!())
        .expect("error while running tauri application");
}
