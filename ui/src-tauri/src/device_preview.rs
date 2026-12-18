// SPDX-License-Identifier: GPL-3.0-or-later
//! Devices-only test build. Keeps its database separate from the installed service.
use nettle_core::storage::{AlertQuery, Database};
use nettle_service::devices::DeviceManager;
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{Arc, Mutex, OnceLock};

struct Preview {
    manager: Arc<DeviceManager>,
    db: Arc<Mutex<Database>>,
}
fn instance() -> Result<&'static Preview, String> {
    static INSTANCE: OnceLock<Result<Preview, String>> = OnceLock::new();
    INSTANCE
        .get_or_init(|| {
            let root = std::env::var_os("LOCALAPPDATA").ok_or("LOCALAPPDATA is unavailable")?;
            let dir = std::path::PathBuf::from(root)
                .join("Nettle")
                .join("DevicesTest");
            std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            let db = Arc::new(Mutex::new(
                Database::open(&dir.join("devices.sqlite")).map_err(|e| e.to_string())?,
            ));
            let (tx, _) = tokio::sync::broadcast::channel(32);
            let manager = Arc::new(DeviceManager::new(db.clone(), tx));
            let scheduler = manager.clone();
            tauri::async_runtime::spawn(async move {
                loop {
                    let manager = scheduler.clone();
                    let _ = tokio::task::spawn_blocking(move || manager.tick()).await;
                    tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                }
            });
            Ok(Preview { manager, db })
        })
        .as_ref()
        .map_err(Clone::clone)
}
#[derive(Deserialize)]
struct Network {
    network: String,
}
#[derive(Deserialize)]
struct Preferences {
    network: String,
    auto_scan: bool,
    interval_minutes: u32,
}
#[derive(Deserialize)]
struct Rename {
    network: String,
    key: String,
    alias: String,
}

pub fn request(action: &str, body: Value) -> Result<Value, String> {
    let p = instance()?;
    let decode = |e: serde_json::Error| e.to_string();
    match action {
        "snapshot" => {
            let snapshot = p.manager.snapshot()?;
            let selected = snapshot.selected.clone();
            let alerts =
                p.db.lock()
                    .unwrap()
                    .read_alerts(&AlertQuery {
                        since: None,
                        unread_only: false,
                        kind: Some("new-device".into()),
                        limit: 100,
                    })
                    .map_err(|e| e.to_string())?;
            let alerts: Vec<_> = alerts
                .into_iter()
                .filter(|a| {
                    serde_json::from_str::<Value>(&a.data_json)
                        .ok()
                        .and_then(|v| v["network_id"].as_str().map(str::to_owned))
                        == selected
                })
                .collect();
            let mut value = serde_json::to_value(snapshot).map_err(decode)?;
            value["preview_mode"] = json!(true);
            value["preview_alerts"] = json!(alerts);
            Ok(value)
        }
        "select" => {
            let b: Network = serde_json::from_value(body).map_err(decode)?;
            p.manager.select(&b.network)?;
            Ok(json!({"ok":true}))
        }
        "scan" => {
            p.manager.start(false)?;
            Ok(json!({"ok":true}))
        }
        "preferences" => {
            let b: Preferences = serde_json::from_value(body).map_err(decode)?;
            p.manager
                .preferences(&b.network, b.auto_scan, b.interval_minutes)?;
            Ok(json!({"ok":true}))
        }
        "rename" => {
            let b: Rename = serde_json::from_value(body).map_err(decode)?;
            p.manager.rename(&b.network, &b.key, &b.alias)?;
            Ok(json!({"ok":true}))
        }
        _ => Err("Unknown device action".into()),
    }
}
