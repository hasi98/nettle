// SPDX-License-Identifier: GPL-3.0-or-later

//! The Nettle window for Linux desktops. It runs as the normal user and asks the service `nettled`
//! for everything it shows.

mod alerts;
mod client;
mod icons;
mod lock;
mod remote;
mod report;
mod save;
mod settings;
mod single;
mod tray;

use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WindowEvent};

use remote::{LocalService, Remote};
use settings::Settings;
use single::Start;

#[tauri::command]
async fn request(app: AppHandle, request: Value) -> Result<Value, String> {
    let answer = client::ask_aside(request).await;
    if matches!(&answer, Err(client::Failure::Refused(why)) if why == remote::LOCKED) {
        // The window whose button was refused asks for permission. There is only one here.
        let _ = app.emit("nettle:locked", "main");
    }
    answer.map_err(|e| e.to_string())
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

/// What this computer calls itself, for people if it has such a name.
fn computer_name() -> String {
    let read = |path: &str| std::fs::read_to_string(path).unwrap_or_default();
    pretty_name(&read("/etc/machine-info")).unwrap_or_else(|| read("/proc/sys/kernel/hostname"))
}

fn pretty_name(machine_info: &str) -> Option<String> {
    let name = machine_info.lines().find_map(|l| l.trim().strip_prefix("PRETTY_HOSTNAME="))?;
    let name = name.trim_matches(['"', '\'']).replace('\\', "");
    (!name.trim().is_empty()).then_some(name)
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
            icons::app_icons,
            remote::commands::remote_list,
            remote::commands::remote_add_server,
            remote::commands::remote_update_server,
            remote::commands::remote_rename,
            remote::commands::remote_remove,
            remote::commands::remote_connect,
            remote::commands::remote_disconnect,
            remote::commands::remote_request,
            remote::commands::remote_icon,
            remote::commands::remote_host_keys,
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
        .setup(move |app| {
            let app = app.handle();
            app.manage(Settings::load(&app.path().app_config_dir()?, &app.path().config_dir()?));
            let theme = gtk::Settings::default().and_then(|s| gtk::prelude::GtkSettingsExt::gtk_icon_theme_name(&s));
            icons::start(theme.map(String::from));
            let remote = Remote::new(app.path().app_config_dir()?, &computer_name(), Arc::new(LocalService), remote::Options::default());
            app.manage(Arc::clone(&remote));
            let events = app.clone();
            tauri::async_runtime::spawn(async move {
                remote.start(Box::new(move |event, payload| { let _ = events.emit(event, payload); })).await;
            });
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
                    // Nobody looks at the other devices now. PCs that look at this one stay connected.
                    let remote = Arc::clone(&window.app_handle().state::<Arc<Remote>>());
                    tauri::async_runtime::spawn(async move { remote.disconnect_all().await });
                }
            }
        })
        .build(tauri::generate_context!());
    let app = match result {
        Ok(app) => app,
        Err(error) => {
            eprintln!("Nettle could not start: {error}");
            std::process::exit(1);
        }
    };
    app.run(|app, event| {
        if let (RunEvent::Exit, Some(remote)) = (event, app.try_state::<Arc<Remote>>()) {
            let remote = Arc::clone(&remote);
            tauri::async_runtime::block_on(async move {
                let _ = tokio::time::timeout(Duration::from_secs(1), remote.stop()).await;
            });
        }
    });
}

#[cfg(test)]
mod tests {
    use super::pretty_name;

    #[test]
    fn prefers_the_name_that_people_gave() {
        assert_eq!(pretty_name("ICON_NAME=computer\nPRETTY_HOSTNAME=\"Anna\\'s Laptop\"\n").as_deref(), Some("Anna's Laptop"));
        assert_eq!(pretty_name("PRETTY_HOSTNAME=\"\"\n"), None);
        assert_eq!(pretty_name(""), None);
    }
}
