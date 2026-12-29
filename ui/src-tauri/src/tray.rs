// SPDX-License-Identifier: GPL-3.0-or-later

//! System tray icon and menu.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tauri::menu::{CheckMenuItem, Menu, MenuItem, Submenu};
use crate::service_client::{NettleClient, ToastPayload, show_desktop_toast};
use serde_json::{Value, json};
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

    let modes = Submenu::new(app, "Network mode", true)?;
    let mut choices = Vec::new();
    for (id, label) in MODES {
        let item = CheckMenuItem::with_id(app, format!("mode-{id}"), label, false, false, None::<&str>)?;
        modes.append(&item)?;
        choices.push(item);
    }
    let (send, receive) = tokio::sync::mpsc::channel::<usize>(1);
    let menu = Menu::with_items(app, &[&open_item, &modes, &pause_item, &panic_item, &quit_item])?;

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
                    match client.panic_firewall().await {
                        Ok(_) => { let _ = handle.emit("nettle:firewall-changed", ()); }
                        // The main window asks for permission.
                        Err(e) if e.contains(nettle_lock::LOCKED) => {
                            crate::ensure_main_window(&handle, &handle.state::<crate::RuntimeFlags>().window_active);
                        }
                        Err(_) => {}
                    }
                });
            }
            "quit" => {
                app.exit(0);
            }
            id => {
                if let Some(index) = MODES.iter().position(|(key, _)| id.strip_prefix("mode-") == Some(*key)) {
                    let _ = send.try_send(index);
                }
            }
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                let app = tray.app_handle();
                let flags = app.state::<crate::RuntimeFlags>();
                crate::opening::begin("tray_click");
                crate::ensure_main_window(app, &flags.window_active);
            }
        })
        .build(app)?;

    if !crate::demo::is_demo_mode() {
        tauri::async_runtime::spawn(watch_modes(app.clone(), choices, receive));
    }
    Ok(())
}

const MODES: [(&str, &str); 4] = [
    ("normal", "Normal"), ("gaming", "Gaming"), ("work", "Work"), ("hotspot", "Hotspot"),
];

fn selected(state: &Value) -> Option<usize> {
    state["modes"].as_array()?;
    let id = state["active"]["id"].as_str().unwrap_or("normal");
    MODES.iter().position(|(key, _)| *key == id)
}

fn indicator(app: &AppHandle, index: Option<usize>, effects: bool) {
    let Some(tray) = app.tray_by_id("nettle-tray") else { return };
    let label = index.map_or("Modes unavailable", |i| MODES[i].1);
    let _ = tray.set_tooltip(Some(format!("Nettle · {label}")));
    let Some(icon) = app.default_window_icon().cloned() else { return };
    let color = match index.filter(|_| effects) {
        Some(1) => [167, 113, 255, 255],
        Some(2) => [60, 155, 255, 255],
        Some(3) => [255, 175, 32, 255],
        _ => { let _ = tray.set_icon(Some(icon)); return; }
    };
    let (w, h) = (icon.width(), icon.height());
    let mut rgba = icon.rgba().to_vec();
    for (pos, pixel) in rgba.chunks_exact_mut(4).enumerate() {
        let dx = (pos as u32 % w) as f32 / w as f32 - 0.75;
        let dy = (pos as u32 / w) as f32 / h as f32 - 0.75;
        let r2 = dx * dx + dy * dy;
        if r2 < 0.06 {
            pixel.copy_from_slice(if r2 < 0.036 { &color } else { &[22, 28, 32, 255] });
        }
    }
    let _ = tray.set_icon(Some(tauri::image::Image::new_owned(rgba, w, h)));
}

fn notify(app: &AppHandle, title: String, detail: &str) {
    show_desktop_toast(app, &ToastPayload {
        alert_id: None, kind: "mode".into(), severity: "info".into(),
        app_name: Some("Network mode".into()), exe_path: None, title,
        body: detail.into(), data_json: "{}".into(),
    });
}

async fn watch_modes(
    app: AppHandle,
    choices: Vec<CheckMenuItem<tauri::Wry>>,
    mut receive: tokio::sync::mpsc::Receiver<usize>,
) {
    let client = app.state::<NettleClient>();
    let mut previous = Value::Null;
    let mut last_icon = None;
    let mut timer = tokio::time::interval(std::time::Duration::from_secs(3));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let request = tokio::select! {
            _ = timer.tick() => None,
            choice = receive.recv() => match choice { Some(i) => Some(i), None => break },
        };
        let old = selected(&previous);
        let result = match request {
            Some(1) if old.is_some() && old != Some(1) && crate::gaming_setup_needed() => {
                crate::GAMING_REQUEST.store(true, Ordering::SeqCst);
                crate::ensure_main_window(&app, &app.state::<crate::RuntimeFlags>().window_active);
                let _ = app.emit("nettle:gaming-request", ());
                client.get_protection("modes").await
            }
            Some(i) if old.is_some() && old != Some(i) => {
                let action = if i == 0 { "normal" } else { "start" };
                let body = if i == 0 { json!({}) } else { json!({"id": MODES[i].0, "minutes": null}) };
                match client.mode_action(action, body).await {
                    Ok(state) => Ok(state),
                    Err(error) => {
                        notify(&app, "Could not switch mode".into(), &error);
                        client.get_protection("modes").await
                    }
                }
            }
            _ => client.get_protection("modes").await,
        };
        let state = result.unwrap_or(Value::Null);
        let current = selected(&state);
        let settings = crate::settings::load_settings();
        let icon = (current, settings.mode_effects != "off");
        if last_icon != Some(icon) {
            indicator(&app, current, icon.1);
            last_icon = Some(icon);
        }
        if old != current || request.is_some() {
            for (i, item) in choices.iter().enumerate() {
                let _ = item.set_checked(current == Some(i));
                let _ = item.set_enabled(current.is_some());
            }
        }
        if state != previous {
            let _ = app.emit("nettle:modes-changed", &state);
            if old.is_some() && current != old && settings.desktop_notifications_enabled && settings.mode_notifications {
                let reason = match state["active"]["by"].as_str() {
                    Some("program") => Some("A selected game is running."),
                    Some("schedule") => Some("Your work schedule has started."),
                    Some("network") => Some("Windows detected a metered connection."),
                    _ => None,
                };
                if let (Some(i), Some(reason)) = (current, reason) {
                    notify(&app, format!("{} mode activated", MODES[i].1), reason);
                }
            }
            previous = state;
        }
    }
}
