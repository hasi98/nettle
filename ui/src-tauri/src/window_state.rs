// SPDX-License-Identifier: GPL-3.0-or-later
//! Remembers the main window's size, position and maximised state in its own small file.

use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Emitter, LogicalSize, Manager, PhysicalPosition, PhysicalSize, WebviewWindow, Window,
};
use windows::Win32::UI::WindowsAndMessaging::{
    GetWindowPlacement, SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED, WINDOWPLACEMENT, WPF_RESTORETOMAXIMIZED,
};

pub const SIZE: (f64, f64) = (1200.0, 720.0);
const DEFAULT_MARGIN: f64 = 16.0;
pub const MIN_SIZE: (f64, f64) = (900.0, 560.0);
const SETTLE: Duration = Duration::from_millis(600);

/// The position is in screen pixels. The size is not, so it survives a change of display scaling.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Saved {
    #[serde(default)]
    wide_layout: bool,
    #[serde(default)]
    responsive_layout: bool,
    x: i32,
    y: i32,
    width: f64,
    height: f64,
    maximized: bool,
}

static LAST: Mutex<Option<Saved>> = Mutex::new(None);
/// Whether the window was last reported as in use, and as maximised.
static REPORTED: Mutex<Option<(bool, bool)>> = Mutex::new(None);
static CHANGES: AtomicU64 = AtomicU64::new(0);
static WAITING: AtomicBool = AtomicBool::new(false);

fn file() -> PathBuf {
    crate::settings::settings_file_path().with_file_name("window.json")
}

fn load(path: &Path) -> Option<Saved> {
    serde_json::from_str(&std::fs::read_to_string(path).ok()?).ok()
}

fn store(path: &Path, saved: &Saved) -> std::io::Result<()> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, serde_json::to_string_pretty(saved)?)
}

/// The usable part of a display, in screen pixels.
#[derive(Debug, Clone, Copy)]
struct Screen {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    scale: f64,
    main: bool,
}

impl Screen {
    fn pixels(&self, length: f64) -> i32 {
        (length * self.scale).round() as i32
    }

    /// How much of a window at its saved place would be visible here.
    fn covers(&self, saved: &Saved) -> i64 {
        let side = |at: i32, length: f64, start: i32, available: i32| {
            let (at, start) = (i64::from(at), i64::from(start));
            let end = (at + i64::from(self.pixels(length))).min(start + i64::from(available));
            (end - at.max(start)).max(0)
        };
        side(saved.x, saved.width, self.x, self.width)
            * side(saved.y, saved.height, self.y, self.height)
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct Placement {
    x: i32,
    y: i32,
    width: i32,
    height: i32,
    min: (f64, f64),
}

/// Where to open the window so that all of it is on a display that exists now.
fn place(saved: Option<&Saved>, screens: &[Screen]) -> Option<Placement> {
    let home = saved.and_then(|s| {
        screens.iter().filter(|screen| screen.covers(s) > 0).max_by_key(|screen| screen.covers(s))
    });
    let screen = home.or(screens.iter().find(|s| s.main)).or(screens.first())?;
    let fit = |length: f64, min: f64, available: i32| {
        screen.pixels(length).clamp(screen.pixels(min).min(available), available)
    };
    // Leave room around defaults where the minimum permits. Explicit resizes can
    // still use the whole work area, even if they match a previous default.
    let default = (
        SIZE.0.min(f64::from(screen.width) / screen.scale - 2.0 * DEFAULT_MARGIN),
        SIZE.1.min(f64::from(screen.height) / screen.scale - 2.0 * DEFAULT_MARGIN),
    );
    let (width, height) = saved.map_or(default, |s| {
        let size = (s.width, s.height);
        if !s.wide_layout && (s.width <= 860.0 || size == (980.0, 640.0)) {
            (default.0, s.height.max(default.1))
        } else if !s.responsive_layout && size == (1100.0, 720.0) {
            default
        } else {
            size
        }
    });
    let width = fit(width, MIN_SIZE.0, screen.width);
    let height = fit(height, MIN_SIZE.1, screen.height);
    let (spare_x, spare_y) = (screen.width - width, screen.height - height);
    let (x, y) = match saved {
        Some(s) if home.is_some() => (
            s.x.clamp(screen.x, screen.x + spare_x),
            s.y.clamp(screen.y, screen.y + spare_y),
        ),
        _ => (screen.x + spare_x / 2, screen.y + spare_y / 2),
    };
    Some(Placement {
        x,
        y,
        width,
        height,
        min: (
            MIN_SIZE.0.min(f64::from(screen.width) / screen.scale),
            MIN_SIZE.1.min(f64::from(screen.height) / screen.scale),
        ),
    })
}

fn screens(window: &WebviewWindow) -> Vec<Screen> {
    let monitors = window.available_monitors().unwrap_or_default();
    monitors
        .iter()
        .map(|monitor| {
            let area = monitor.work_area();
            Screen {
                x: area.position.x,
                y: area.position.y,
                width: area.size.width as i32,
                height: area.size.height as i32,
                scale: monitor.scale_factor(),
                // Windows always puts the main display at 0,0.
                main: *monitor.position() == PhysicalPosition::new(0, 0),
            }
        })
        .filter(|s| s.width > 0 && s.height > 0)
        .collect()
}

/// Puts the hidden main window where it was last time, or at its usual size in the middle.
pub fn restore(window: &WebviewWindow) {
    let saved = load(&file());
    let Some(to) = place(saved.as_ref(), &screens(window)) else { return };
    let position = PhysicalPosition::new(to.x, to.y);
    let _ = window.set_min_size(Some(LogicalSize::new(to.min.0, to.min.1)));
    // Moving first switches the window to the scaling of that display.
    let _ = window.set_position(position);
    let _ = window.set_size(PhysicalSize::new(to.width as u32, to.height as u32));
    let _ = window.set_position(position);
    if saved.is_some_and(|s| s.maximized) {
        let _ = window.maximize();
    }
}

/// Opening on another display because one is missing must not replace the saved place.
pub fn shown(window: &WebviewWindow) {
    *LAST.lock().unwrap_or_else(|e| e.into_inner()) = current(window);
}

fn current(window: &WebviewWindow) -> Option<Saved> {
    if !window.is_visible().ok()? {
        return None;
    }
    let mut placement = WINDOWPLACEMENT {
        length: std::mem::size_of::<WINDOWPLACEMENT>() as u32,
        ..Default::default()
    };
    unsafe { GetWindowPlacement(window.hwnd().ok()?, &mut placement) }.ok()?;
    let monitor = window.current_monitor().ok()??;
    let state = placement.showCmd as i32;
    let minimized = state == SW_SHOWMINIMIZED.0;
    let maximized = state == SW_SHOWMAXIMIZED.0
        || minimized && placement.flags.contains(WPF_RESTORETOMAXIMIZED);
    let (x, y, width, height) = if minimized || maximized {
        // These coordinates leave out a taskbar at the top or left.
        let (normal, area) = (placement.rcNormalPosition, monitor.work_area().position);
        (
            normal.left + area.x - monitor.position().x,
            normal.top + area.y - monitor.position().y,
            normal.right - normal.left,
            normal.bottom - normal.top,
        )
    } else {
        // The placement of a window snapped to a side is where it was before that.
        let (at, size) = (window.outer_position().ok()?, window.outer_size().ok()?);
        (at.x, at.y, size.width as i32, size.height as i32)
    };
    let scale = monitor.scale_factor();
    Some(Saved {
        wide_layout: true,
        responsive_layout: true,
        x,
        y,
        width: f64::from(width) / scale,
        height: f64::from(height) / scale,
        maximized,
    })
}

pub fn save(app: &AppHandle) {
    let Some(now) = app.get_webview_window("main").and_then(|w| current(&w)) else { return };
    let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
    if *last != Some(now) && store(&file(), &now).is_ok() {
        *last = Some(now);
    }
}

/// Saves once the window has been left alone for a moment, not at every step of a drag.
pub fn changed(app: &AppHandle) {
    CHANGES.fetch_add(1, Ordering::SeqCst);
    if WAITING.swap(true, Ordering::SeqCst) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut seen = 0;
        while seen != CHANGES.load(Ordering::SeqCst) {
            seen = CHANGES.load(Ordering::SeqCst);
            tokio::time::sleep(SETTLE).await;
        }
        WAITING.store(false, Ordering::SeqCst);
        save(&app);
    });
}

/// Dragging an edge resizes many times a second, so only real changes are passed on.
pub fn resized(window: &Window, window_active: &AtomicBool) {
    let app = window.app_handle();
    let minimized = window.is_minimized().unwrap_or(false);
    let active = window.is_visible().unwrap_or(true) && !minimized;
    let maximized = window.is_maximized().unwrap_or(false);
    let before = REPORTED
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .replace((active, maximized));
    if before.map(|b| b.0) != Some(active) {
        if let Some(win) = app.get_webview_window("main") {
            crate::set_main_webview_memory_target(&win, active);
        }
        window_active.store(active, Ordering::SeqCst);
        let _ = app.emit("nettle:window-active", active);
    }
    if before.map(|b| b.1) != Some(maximized) {
        let _ = app.emit("nettle:window-maximized", maximized);
    }
    changed(app);
}

pub fn closing(app: &AppHandle) {
    save(app);
    *REPORTED.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

#[cfg(test)]
mod tests {
    use super::*;

    const HD: Screen = Screen { x: 0, y: 0, width: 1920, height: 1040, scale: 1.0, main: true };
    const LEFT_4K: Screen =
        Screen { x: -3840, y: 0, width: 3840, height: 2100, scale: 1.5, main: false };

    fn saved(x: i32, y: i32, width: f64, height: f64) -> Saved {
        Saved { wide_layout: true, responsive_layout: true, x, y, width, height, maximized: false }
    }

    fn at(saved: Option<Saved>, screens: &[Screen]) -> (i32, i32, i32, i32) {
        let p = place(saved.as_ref(), screens).unwrap();
        (p.x, p.y, p.width, p.height)
    }

    #[test]
    fn opens_at_the_usual_size_in_the_middle_of_the_main_display() {
        assert_eq!(at(None, &[LEFT_4K, HD]), (360, 160, 1200, 720));
        assert_eq!(place(None, &[HD]).unwrap().min, MIN_SIZE);
        assert_eq!(place(None, &[]), None);
    }

    #[test]
    fn upgrades_compact_windows_once() {
        let old: Saved = serde_json::from_str(r#"{"x":10,"y":20,"width":860,"height":595,"maximized":false}"#).unwrap();
        assert_eq!(at(Some(old), &[HD]), (10, 20, 1200, 720));
        assert_eq!(at(Some(saved(10, 20, 900.0, 595.0)), &[HD]), (10, 20, 900, 595));
    }

    #[test]
    fn upgrades_only_the_previous_default_and_preserves_its_position() {
        let recent = saved(100, 50, 1100.0, 720.0);
        let old = Saved { responsive_layout: false, ..recent };
        assert_eq!(at(Some(old), &[HD]), (100, 50, 1200, 720));
        assert_eq!(at(Some(recent), &[HD]), (100, 50, 1100, 720));
        assert_eq!(at(Some(Saved { height: 700.0, ..old }), &[HD]), (100, 50, 1100, 700));
    }

    #[test]
    fn fits_a_square_display_without_reducing_a_saved_size() {
        let square = Screen { width: 1280, height: 1280, scale: 1.25, ..HD };
        assert_eq!(at(None, &[square]), (20, 190, 1240, 900));
        assert_eq!(at(Some(saved(0, 0, 1024.0, 800.0)), &[square]), (0, 0, 1280, 1000));
    }

    #[test]
    fn returns_to_the_saved_place() {
        assert_eq!(at(Some(saved(100, 50, 1200.0, 700.0)), &[HD]), (100, 50, 1200, 700));
        let on_second = saved(-3000, 90, 1000.0, 600.0);
        assert_eq!(at(Some(on_second), &[HD, LEFT_4K]), (-3000, 90, 1500, 900));
    }

    #[test]
    fn a_missing_display_or_a_moved_one_never_hides_the_window() {
        let gone = saved(-3000, 90, 1000.0, 600.0);
        assert_eq!(at(Some(gone), &[HD]), (460, 220, 1000, 600));
        // Mostly outside: pulled in until all of it is visible.
        assert_eq!(at(Some(saved(1900, 1000, 980.0, 640.0)), &[HD]), (940, 400, 980, 640));
        assert_eq!(at(Some(saved(-900, -600, 980.0, 640.0)), &[HD]), (0, 0, 980, 640));
        // Next to the taskbar at the top of the display.
        let below_taskbar = Screen { y: 40, ..HD };
        assert_eq!(at(Some(saved(10, 0, 980.0, 640.0)), &[below_taskbar]), (10, 40, 980, 640));
    }

    #[test]
    fn keeps_its_apparent_size_when_scaling_changes() {
        let zoomed = Screen { scale: 1.5, ..HD };
        assert_eq!(at(Some(saved(100, 20, 980.0, 640.0)), &[zoomed]), (100, 20, 1470, 960));
        assert_eq!(at(None, &[zoomed]), (60, 24, 1800, 992));
    }

    #[test]
    fn is_never_larger_than_the_display() {
        assert_eq!(at(Some(saved(0, 0, 3000.0, 2000.0)), &[HD]), (0, 0, 1920, 1040));
        // A small laptop at 150 %: less than the usual minimum fits, so the minimum shrinks too.
        let small = Screen { width: 1366, height: 728, scale: 1.5, ..HD };
        let p = place(None, &[small]).unwrap();
        assert_eq!((p.x, p.y, p.width, p.height), (8, 0, 1350, 728));
        assert!(p.min.0 == MIN_SIZE.0 && p.min.1 < 486.0);
    }

    #[test]
    fn impossible_numbers_still_give_a_usable_window() {
        for odd in [
            saved(i32::MAX, i32::MIN, 1e300, 1e300),
            saved(0, 0, -5.0, 0.0),
            saved(i32::MIN, i32::MAX, 900.0, 600.0),
        ] {
            let p = place(Some(&odd), &[HD, LEFT_4K]).unwrap();
            assert!(p.width >= 900 && p.height >= 560 && p.x >= -3840 && p.x + p.width <= 1920);
            assert!(p.y >= 0 && p.y + p.height <= 2100);
        }
    }

    #[test]
    fn a_damaged_file_means_the_usual_size() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Nettle").join("window.json");
        assert_eq!(load(&path), None);
        let state = Saved { maximized: true, ..saved(-7, 12, 980.0 + 2.0 / 3.0, 640.0) };
        store(&path, &state).unwrap();
        assert_eq!(load(&path), Some(state));
        for bad in [
            "",
            "{",
            "null",
            "[]",
            "\u{0}\u{0}\u{0}",
            r#"{"x":1,"y":2}"#,
            r#"{"x":"1","y":2,"width":900,"height":600,"maximized":false}"#,
            r#"{"x":1,"y":2,"width":1e999,"height":600,"maximized":false}"#,
            r#"{"x":99999999999,"y":2,"width":900,"height":600,"maximized":false}"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            assert_eq!(load(&path), None, "{bad}");
        }
    }
}
