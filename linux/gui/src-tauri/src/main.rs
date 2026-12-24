// SPDX-License-Identifier: GPL-3.0-or-later

//! The Nettle window for Linux desktops. It runs as the normal user and asks the service `nettled`
//! for everything it shows.

mod alerts;
mod client;
mod report;
mod save;
mod settings;
mod single;
mod tray;

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager, WindowEvent};

use settings::Settings;
use single::Start;

#[tauri::command]
async fn request(request: Value) -> Result<Value, String> {
    // A thread for each request, so a slow history does not hold up the live speeds.
    tauri::async_runtime::spawn_blocking(move || client::ask(&request))
        .await
        .map_err(|e| e.to_string())?
        .map_err(|e| e.to_string())
}

/// Shows the window, on another view if one is given.
fn open(app: &AppHandle, view: Option<&str>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
    if let Some(view) = view {
        let _ = app.emit("nettle:open", view);
    }
}

/// Whether closing the window only hides it. Never without a tray, because nobody could quit then.
fn stays_open(app: &AppHandle) -> bool {
    app.state::<Settings>().stored().close_to_tray && app.try_state::<tray::Tray>().is_some() && tray::available()
}

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.iter().any(|a| a == "--version") {
        println!("nettle-gui {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    if std::fs::metadata("/proc/self").is_ok_and(|me| me.uid() == 0) {
        eprintln!("Start Nettle as your normal user, without sudo.");
        std::process::exit(1);
    }
    let hidden = args.iter().any(|a| a == "--hidden");
    let private = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from).filter(|p| p.is_absolute());
    let start = single::start(private.as_deref(), !hidden);
    if matches!(start, Start::Second) {
        return;
    }
    // WebKitGTK shows an empty window with the NVIDIA driver on many systems.
    const DMABUF: &str = "WEBKIT_DISABLE_DMABUF_RENDERER";
    if Path::new("/proc/driver/nvidia/version").exists() && std::env::var_os(DMABUF).is_none() {
        std::env::set_var(DMABUF, "1");
    }
    // Desktops find the name and icon of the window with this, also on Wayland.
    gtk::glib::set_prgname(Some("nettle-gui"));

    let result = tauri::Builder::default()
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            request,
            settings::get_desktop_settings,
            settings::set_desktop_settings,
            save::save_csv,
            report::problem_report,
        ])
        .setup(move |app| {
            let app = app.handle();
            app.manage(Settings::load(&app.path().app_config_dir()?, &app.path().config_dir()?));
            tray::create(app);
            if let Start::First(first) = start {
                let app = app.clone();
                first.listen(move || open(&app, None));
            }
            alerts::watch(app.clone());
            if !hidden {
                open(app, None);
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if stays_open(window.app_handle()) && window.hide().is_ok() {
                    api.prevent_close();
                }
            }
        })
        .run(tauri::generate_context!());
    if let Err(error) = result {
        eprintln!("Nettle could not start: {error}");
        std::process::exit(1);
    }
}
