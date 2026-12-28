// SPDX-License-Identifier: GPL-3.0-or-later

//! The window that asks about a new program. It reads the waiting questions from the service itself and shows them one
//! after the other, so there is never more than one window. It also works while only the tray icon runs.

use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Mutex;
use std::time::Duration;

use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, Manager, State};

use crate::service_client::{place_popup, NettleClient, TOAST_SIZE};

const LABEL: &str = "ask-popup";
const SIZE: (f64, f64) = (400.0, 262.0);

#[derive(Default)]
pub struct AskPopup {
    /// Programs that the user put off. They stay in the list of the Protection page.
    later: Mutex<HashSet<String>>,
    /// Set while the main window should open its Protection page.
    pending: Mutex<Option<Value>>,
}

/// How much room the window needs at the bottom, for other popups.
pub fn height(app: &AppHandle) -> f64 {
    if app.get_webview_window(LABEL).is_some() { SIZE.1 + 8.0 } else { 0.0 }
}

/// The program that a message of the alert stream asks about. `None` for every other alert.
pub fn asked_path(alert: &Value) -> Option<&str> {
    let path = alert["path"].as_str().or(alert["exe_path"].as_str());
    (alert["kind"] == "ask").then(|| path.unwrap_or_default())
}

/// Shows a question that just came.
pub fn asked(app: &AppHandle, path: &str) {
    let _ = app.emit("nettle:ask-changed", ());
    if let Ok(mut later) = app.state::<AskPopup>().later.lock() {
        later.remove(path);
    }
    if crate::settings::load_settings().desktop_notifications_enabled {
        show(app);
    }
}

/// Shows questions that came while nobody listened.
pub async fn check(app: &AppHandle) {
    let Ok(ask) = app.state::<NettleClient>().get_protection("ask").await else { return };
    let is_new = has_new(&ask, &app.state::<AskPopup>().later.lock().map(|l| l.clone()).unwrap_or_default());
    if is_new && crate::settings::load_settings().desktop_notifications_enabled {
        show(app);
    }
}

fn has_new(ask: &Value, later: &HashSet<String>) -> bool {
    ask["mode"] == "ask" && ask["waiting"].as_array().is_some_and(|w| w.iter().filter_map(|q| q["path"].as_str()).any(|p| !later.contains(p)))
}

fn show(app: &AppHandle) {
    if app.get_webview_window(LABEL).is_some() {
        return;
    }
    // Never takes the focus: a key press that was meant for another program must not answer.
    let window = tauri::WebviewWindowBuilder::new(app, LABEL, tauri::WebviewUrl::App("index.html?view=ask".into()))
        .title("Nettle: new program")
        .inner_size(SIZE.0, SIZE.1)
        .resizable(false)
        .decorations(false)
        .transparent(true)
        .skip_taskbar(true)
        .always_on_top(true)
        .focused(false)
        .shadow(false)
        .build();
    if let Ok(window) = window {
        place_popup(&window, SIZE, 0.0);
        if let Some(toast) = app.get_webview_window("alert-toast") {
            place_popup(&toast, TOAST_SIZE, height(app));
        }
    }
}

fn close(app: &AppHandle, later: Vec<String>) {
    if let Ok(mut before) = app.state::<AskPopup>().later.lock() {
        *before = later.into_iter().collect();
    }
    if let Some(window) = app.get_webview_window(LABEL) {
        let _ = window.close();
    }
}

#[tauri::command]
pub fn ask_popup_later(state: State<'_, AskPopup>) -> Vec<String> {
    state.later.lock().map(|l| l.iter().cloned().collect()).unwrap_or_default()
}

#[tauri::command]
pub async fn ask_popup_close(app: AppHandle, later: Vec<String>) {
    close(&app, later);
    // A question that came in this moment found a window that was about to close.
    tokio::time::sleep(Duration::from_millis(700)).await;
    check(&app).await;
}

#[tauri::command]
pub fn ask_popup_open_nettle(app: AppHandle, unlock: bool, later: Vec<String>) {
    close(&app, later);
    if let Ok(mut pending) = app.state::<AskPopup>().pending.lock() {
        *pending = Some(json!({ "unlock": unlock }));
    }
    let flags = app.state::<crate::RuntimeFlags>();
    crate::ensure_main_window(&app, &flags.window_active);
    flags.window_active.store(true, Ordering::SeqCst);
    // A window that is still loading asks for this by itself when it is ready.
    let _ = app.emit("nettle:open-protection", ());
}

#[tauri::command]
pub fn take_pending_protection(state: State<'_, AskPopup>) -> Option<Value> {
    state.pending.lock().ok()?.take()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_questions_among_alerts() {
        assert_eq!(asked_path(&json!({ "id": 0, "kind": "ask", "path": "C:\\a.exe", "name": "A" })), Some("C:\\a.exe"));
        assert_eq!(asked_path(&json!({ "id": 0, "kind": "ask", "exe_path": "C:\\a.exe" })), Some("C:\\a.exe"));
        assert_eq!(asked_path(&json!({ "id": 4, "kind": "first-app", "exe_path": "C:\\a.exe" })), None);
        assert_eq!(asked_path(&json!([])), None);
    }

    #[test]
    fn opens_only_for_programs_that_were_not_put_off() {
        let later = HashSet::from(["a".to_string()]);
        let ask = |mode: &str, paths: &[&str]| json!({ "mode": mode, "waiting": paths.iter().map(|p| json!({ "path": p })).collect::<Vec<_>>() });
        assert!(has_new(&ask("ask", &["a", "b"]), &later));
        assert!(!has_new(&ask("ask", &["a"]), &later));
        assert!(!has_new(&ask("off", &["b"]), &later));
        assert!(!has_new(&json!({}), &later));
    }
}
