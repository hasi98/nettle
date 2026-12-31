// SPDX-License-Identifier: GPL-3.0-or-later
//! Serialize main window requests and optionally trace cold reopens.
use std::io::Write;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

use tauri::{AppHandle, Emitter, Manager, WebviewWindow};

pub static PENDING_SHOW: AtomicBool = AtomicBool::new(false);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static START: Mutex<Option<Instant>> = Mutex::new(None);

#[derive(Debug, PartialEq, serde::Serialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum Navigation {
    Alert(Option<i64>),
    NotificationSettings,
}

#[derive(Default)]
struct Requests {
    closing: bool,
    requested: bool,
    running: bool,
    navigation: Vec<Navigation>,
}

impl Requests {
    fn enqueue(&mut self, action: Option<Navigation>) -> bool {
        self.navigation.extend(action);
        self.requested = true;
        self.start()
    }

    fn start(&mut self) -> bool {
        if self.running || self.closing || !self.requested {
            return false;
        }
        self.running = true;
        self.requested = false;
        true
    }

    fn take(&mut self, current: bool) -> Vec<Navigation> {
        if self.closing || !current {
            return Vec::new();
        }
        std::mem::take(&mut self.navigation)
    }
}

fn requests() -> std::sync::MutexGuard<'static, Requests> {
    static QUEUE: std::sync::LazyLock<Mutex<Requests>> = std::sync::LazyLock::new(Default::default);
    QUEUE.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn request(app: &AppHandle, action: Option<Navigation>) {
    let start = requests().enqueue(action);
    if start {
        run_worker(app.clone());
    }
}

pub fn finish_close(app: &AppHandle) {
    let start = {
        let mut queue = requests();
        queue.closing = false;
        queue.start()
    };
    if start {
        run_worker(app.clone());
    }
}

fn run_worker(app: AppHandle) {
    // WebView2 creation waits on the event loop. Never hold the queue lock
    // across native calls or block the thread that dispatched the request.
    tauri::async_runtime::spawn_blocking(move || loop {
        crate::ensure_main_window(&app);
        let notify = !requests().navigation.is_empty();
        if notify {
            let _ = app.emit_to("main", "nettle:main-navigation", ());
        }
        let mut queue = requests();
        queue.running = false;
        if !queue.start() {
            break;
        }
    });
}

// React drains after subscribing, so an early or repeated wakeup is harmless.
#[tauri::command]
pub fn take_main_navigation(window: WebviewWindow, generation: u64) -> Vec<Navigation> {
    if window.label() != "main" {
        return Vec::new();
    }
    let actions = requests().take(is_current(generation));
    if !actions.is_empty() {
        mark("navigation_taken", None);
    }
    actions
}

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
    requests().closing = true;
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlapping_requests_share_one_worker_and_keep_navigation_order() {
        let mut queue = Requests::default();
        assert!(queue.enqueue(None));
        assert!(!queue.enqueue(Some(Navigation::Alert(Some(7)))));
        assert!(!queue.enqueue(Some(Navigation::NotificationSettings)));
        queue.running = false;
        assert!(queue.start());
        assert_eq!(
            queue.take(true),
            vec![Navigation::Alert(Some(7)), Navigation::NotificationSettings]
        );
        assert!(queue.take(true).is_empty());
        queue.running = false;
        assert!(!queue.start());
    }

    #[test]
    fn hidden_start_defers_launch_until_destroyed_and_rejects_stale_readers() {
        let mut queue = Requests {
            closing: true,
            ..Default::default()
        };
        assert!(!queue.enqueue(None));
        assert!(!queue.enqueue(Some(Navigation::Alert(None))));
        assert!(queue.take(true).is_empty());
        queue.closing = false;
        assert!(queue.start());
        assert!(queue.take(false).is_empty());
        assert_eq!(queue.take(true), vec![Navigation::Alert(None)]);
    }
}
