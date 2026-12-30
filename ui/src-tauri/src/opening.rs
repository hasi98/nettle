// SPDX-License-Identifier: GPL-3.0-or-later
//! Optional timings for a cold tray reopen. No file is written unless explicitly enabled.
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use tauri::{Emitter, Manager, WebviewWindow};

pub static PENDING_SHOW: AtomicBool = AtomicBool::new(false);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static START: Mutex<Option<Instant>> = Mutex::new(None);

pub fn begin_pending() -> u64 {
    let generation = GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
    PENDING_SHOW.store(true, Ordering::SeqCst);
    generation
}

pub fn is_current(generation: u64) -> bool {
    GENERATION.load(Ordering::SeqCst) == generation
}

pub fn current_generation() -> u64 {
    GENERATION.load(Ordering::SeqCst)
}

pub fn closed() {
    PENDING_SHOW.store(false, Ordering::SeqCst);
    *START.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

pub fn begin(origin: &str) {
    if std::env::var_os("NETTLE_UI_OPEN_TRACE").is_some() {
        *START.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
        mark(origin, None);
    }
}

pub fn mark(stage: &str, web_ms: Option<f64>) {
    let Some(path) = std::env::var_os("NETTLE_UI_OPEN_TRACE") else {
        return;
    };
    let start = START.lock().unwrap_or_else(|e| e.into_inner());
    let Some(start) = *start else { return };
    let line = serde_json::json!({
        "stage": stage,
        "elapsed_ms": start.elapsed().as_secs_f64() * 1000.0,
        "web_ms": web_ms,
    });
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        let _ = writeln!(file, "{line}");
    }
}

pub fn show_pending(window: &WebviewWindow) {
    if !PENDING_SHOW.swap(false, Ordering::SeqCst) {
        return;
    }
    let _ = window.show();
    let _ = window.set_focus();
    crate::window_state::shown(window);
    crate::set_main_webview_memory_target(window, true);
    window
        .app_handle()
        .state::<crate::RuntimeFlags>()
        .window_active
        .store(true, Ordering::SeqCst);
    let _ = window.app_handle().emit("nettle:window-active", true);
    mark("native_show", None);
}

#[tauri::command]
pub fn opening_shell_ready(window: WebviewWindow, web_ms: f64) -> bool {
    if window.label() != "main" {
        return false;
    }
    mark("html_shell_ready", Some(web_ms));
    show_pending(&window);
    std::env::var_os("NETTLE_UI_OPEN_TRACE").is_some()
}

#[tauri::command]
pub fn opening_milestone(window: WebviewWindow, stage: String, web_ms: f64) {
    if window.label() == "main"
        && matches!(
            stage.as_str(),
            "shell_frame" | "react_frame" | "traffic_data_ready" | "traffic_data_error"
        )
    {
        mark(&stage, Some(web_ms));
    }
}
