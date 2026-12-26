// SPDX-License-Identifier: GPL-3.0-or-later

//! What the Remote tab can ask for. Names and arguments are listed in `gui/src/remoteTypes.ts`, the same as in the Windows app.

use std::sync::Arc;

use serde_json::Value;
use tauri::State;

use super::{other, Access, FoundPc, HostKey, HostStatus, Remote, RemoteDevice, Result, ServerInput};

type App<'a> = State<'a, Arc<Remote>>;

#[tauri::command]
pub async fn remote_list(remote: App<'_>) -> Result<Vec<RemoteDevice>> {
    remote.new_problem().map_or_else(|| Ok(remote.list()), |problem| Err(other(problem)))
}

#[tauri::command]
pub async fn remote_add_server(remote: App<'_>, input: ServerInput) -> Result<RemoteDevice> {
    remote.add_server(input)
}

#[tauri::command]
pub async fn remote_update_server(remote: App<'_>, id: String, input: ServerInput) -> Result<RemoteDevice> {
    remote.update_server(&id, input)
}

#[tauri::command]
pub async fn remote_rename(remote: App<'_>, id: String, name: String) -> Result<RemoteDevice> {
    remote.rename(&id, &name)
}

#[tauri::command]
pub async fn remote_remove(remote: App<'_>, id: String) -> Result<()> {
    remote.remove(&id).await
}

#[tauri::command]
pub async fn remote_connect(remote: App<'_>, id: String) -> Result<()> {
    remote.connect(&id)
}

#[tauri::command]
pub async fn remote_disconnect(remote: App<'_>, id: String) -> Result<()> {
    remote.disconnect(&id);
    Ok(())
}

#[tauri::command]
pub async fn remote_request(remote: App<'_>, id: String, request: Value) -> Result<Value> {
    remote.request(&id, &request).await
}

#[tauri::command]
pub async fn remote_icon(remote: App<'_>, id: String, app: String) -> Result<Value> {
    remote.icon(&id, &app).await
}

#[tauri::command]
pub async fn remote_host_keys(remote: App<'_>, id: String) -> Result<Vec<HostKey>> {
    remote.host_keys(&id).await
}

#[tauri::command]
pub async fn remote_trust_host(remote: App<'_>, id: String, fingerprints: Vec<String>) -> Result<()> {
    remote.trust_host(&id, &fingerprints).await
}

#[tauri::command]
pub async fn remote_find_pcs(remote: App<'_>) -> Result<Vec<FoundPc>> {
    remote.find_pcs().await
}

#[tauri::command]
pub async fn remote_pair(remote: App<'_>, endpoint_id: String, name: String, code: String) -> Result<RemoteDevice> {
    remote.pair(&endpoint_id, &name, &code).await
}

#[tauri::command]
pub async fn remote_host_status(remote: App<'_>) -> Result<HostStatus> {
    Ok(remote.host_status())
}

#[tauri::command]
pub async fn remote_host_enable(remote: App<'_>, enabled: bool) -> Result<HostStatus> {
    if !enabled {
        remote.host_check_lock(None).await?;
    }
    remote.host_enable(enabled).await
}

#[tauri::command]
pub async fn remote_host_start_pairing(remote: App<'_>) -> Result<HostStatus> {
    remote.host_start_pairing()
}

#[tauri::command]
pub async fn remote_host_stop_pairing(remote: App<'_>) -> Result<HostStatus> {
    Ok(remote.host_stop_pairing())
}

#[tauri::command]
pub async fn remote_host_answer(remote: App<'_>, request_id: String, access: Option<Access>) -> Result<HostStatus> {
    remote.host_answer(&request_id, access)
}

#[tauri::command]
pub async fn remote_host_set_access(remote: App<'_>, id: String, access: Access) -> Result<HostStatus> {
    remote.host_check_lock(Some(&id)).await?;
    remote.host_set_access(&id, access)
}

#[tauri::command]
pub async fn remote_host_forget(remote: App<'_>, id: String) -> Result<HostStatus> {
    remote.host_check_lock(Some(&id)).await?;
    remote.host_forget(&id)
}

#[tauri::command]
pub async fn remote_lock_status(remote: App<'_>, id: String) -> Result<Value> {
    remote.lock_status(&id).await
}

#[tauri::command]
pub async fn remote_lock_request(remote: App<'_>, id: String) -> Result<()> {
    remote.lock_request(&id).await
}

#[tauri::command]
pub async fn remote_lock_passcode(remote: App<'_>, id: String, passcode: Option<String>) -> Result<()> {
    remote.lock_passcode(&id, passcode.as_deref()).await
}

#[tauri::command]
pub async fn remote_lock_off(remote: App<'_>, id: String) -> Result<()> {
    remote.lock_off(&id).await
}
