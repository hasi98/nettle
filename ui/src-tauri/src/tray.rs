// SPDX-License-Identifier: GPL-3.0-or-later

//! System tray icon, menu, and frameless mini-widget popup toggle.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tauri::menu::{CheckMenuItem, Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager};

pub fn setup_tray(
    app: &AppHandle,
    paused_live: Arc<AtomicBool>,
    window_active: Arc<AtomicBool>,
) -> tauri::Result<()> {
    let open_item = MenuItem::with_id(app, "open", "Open Nettle", true, None::<&str>)?;
    let pause_item = CheckMenuItem::with_id(
        app,
        "pause",
        "Pause live updates",
        true,
        false,
        None::<&str>,
    )?;
    let panic_item = MenuItem::with_id(
        app,
        "panic",
        "Panic: Remove all Nettle rules",
        true,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, "quit", "Quit UI", true, None::<&str>)?;

    let menu = Menu::with_items(app, &[&open_item, &pause_item, &panic_item, &quit_item])?;

    let pause_menu_clone = pause_item.clone();
    let paused_for_menu = Arc::clone(&paused_live);
    let active_for_menu = Arc::clone(&window_active);

    let mut builder = TrayIconBuilder::with_id("nettle-tray")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .tooltip("Nettle Network Monitor");

    if let Some(icon) = app.default_window_icon().cloned() {
        builder = builder.icon(icon);
    }

    builder
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "open" => {
                crate::ensure_main_window(app, &active_for_menu);
            }
            "pause" => {
                let next = !paused_for_menu.load(Ordering::SeqCst);
                paused_for_menu.store(next, Ordering::SeqCst);
                let _ = pause_menu_clone.set_checked(next);
                let _ = app.emit("nettle:live-paused", next);
            }
            "panic" => {
                let handle = app.clone();
                tauri::async_runtime::spawn(async move {
                    let client = handle.state::<crate::service_client::NettleClient>();
                    if client.panic_firewall().await.is_ok() {
                        let _ = handle.emit("nettle:firewall-changed", ());
                    }
                });
            }
            "quit" => {
                app.exit(0);
            }
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                position,
                ..
            } = event
            {
                let app = tray.app_handle();
                if let Some(popup) = app.get_webview_window("tray-popup") {
                    let _ = popup.close();
                } else {
                    let x = (position.x as i32 - 160).max(8) as f64;
                    let y = (position.y as i32 - 232).max(8) as f64;
                    if let Ok(popup) = tauri::WebviewWindowBuilder::new(
                        app,
                        "tray-popup",
                        tauri::WebviewUrl::App("index.html?view=tray".into()),
                    )
                    .title("Nettle")
                    .inner_size(320.0, 220.0)
                    .resizable(false)
                    .decorations(false)
                    .transparent(true)
                    .skip_taskbar(true)
                    .always_on_top(true)
                    .position(x, y)
                    .build()
                    {
                        let _ = popup.set_focus();
                    }
                }
            }
        })
        .build(app)?;

    Ok(())
}
