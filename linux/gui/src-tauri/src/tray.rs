// SPDX-License-Identifier: GPL-3.0-or-later

//! The tray icon. Some desktops have no tray, such as GNOME without the AppIndicator extension.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;

use gtk::gio;
use gtk::glib::prelude::ToVariant;
use serde_json::Value;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, Wry};

pub struct Tray {
    speeds: MenuItem<Wry>,
    alerts: MenuItem<Wry>,
    shown: Mutex<(String, String)>,
}

/// Without a tray the app works the same, but closing the window quits.
pub fn create(app: &AppHandle) {
    // The library panics when neither libayatana-appindicator nor libappindicator is there.
    if let Ok(Ok(tray)) = catch_unwind(AssertUnwindSafe(|| build(app))) {
        app.manage(tray);
    } else {
        eprintln!("Nettle: no tray icon, because libayatana-appindicator3 could not be used");
    }
}

fn build(app: &AppHandle) -> tauri::Result<Tray> {
    let open = MenuItem::with_id(app, "open", "Open Nettle", true, None::<&str>)?;
    let alerts = MenuItem::with_id(app, "alerts", "Alerts", true, None::<&str>)?;
    let speeds = MenuItem::with_id(app, "speeds", "Connecting to the service", false, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
    let line = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &alerts, &speeds, &line, &quit])?;
    TrayIconBuilder::with_id("nettle")
        .icon(tauri::include_image!("icons/128x128.png"))
        .menu(&menu)
        .on_menu_event(|app, event| match event.id.as_ref() {
            "open" => crate::open(app, None),
            "alerts" => crate::open(app, Some("alerts")),
            "quit" => app.exit(0),
            _ => {}
        })
        .build(app)?;
    Ok(Tray { speeds, alerts, shown: Mutex::default() })
}

impl Tray {
    /// `status` is `None` when the service does not answer.
    pub fn update(&self, status: Option<&Value>) {
        let next = texts(status);
        let mut shown = self.shown.lock().unwrap_or_else(|e| e.into_inner());
        if *shown != next {
            let _ = self.speeds.set_text(&next.0);
            let _ = self.alerts.set_text(&next.1);
            *shown = next;
        }
    }
}

fn texts(status: Option<&Value>) -> (String, String) {
    let Some(status) = status else { return ("No connection to the service".into(), "Alerts".into()) };
    let speed = |field: &str| rate(status[field].as_f64().unwrap_or(0.0));
    let alerts = match status["unread_alerts"].as_u64() {
        None | Some(0) => "Alerts".into(),
        Some(n) => format!("Alerts ({n} new)"),
    };
    (format!("Down {}, up {}", speed("down_bps"), speed("up_bps")), alerts)
}

fn rate(bytes: f64) -> String {
    let mut value = bytes.max(0.0);
    let mut unit = "B/s";
    for larger in ["kB/s", "MB/s", "GB/s", "TB/s"] {
        if value < 999.5 {
            break;
        }
        value /= 1000.0;
        unit = larger;
    }
    let decimals = usize::from(unit != "B/s" && value < 99.95);
    format!("{value:.decimals$} {unit}")
}

/// Whether the desktop shows tray icons right now. An extension or panel can come and go.
pub fn available() -> bool {
    let ask = || {
        let bus = gio::bus_get_sync(gio::BusType::Session, None::<&gio::Cancellable>).ok()?;
        let answer = bus
            .call_sync(
                Some("org.kde.StatusNotifierWatcher"),
                "/StatusNotifierWatcher",
                "org.freedesktop.DBus.Properties",
                "Get",
                Some(&("org.kde.StatusNotifierWatcher", "IsStatusNotifierHostRegistered").to_variant()),
                None,
                gio::DBusCallFlags::NO_AUTO_START,
                1000,
                None::<&gio::Cancellable>,
            )
            .ok()?;
        answer.try_child_value(0)?.as_variant()?.get::<bool>()
    };
    ask().unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn menu_texts() {
        let status = json!({ "down_bps": 1_260_000, "up_bps": 640, "unread_alerts": 3 });
        assert_eq!(texts(Some(&status)), ("Down 1.3 MB/s, up 640 B/s".into(), "Alerts (3 new)".into()));
        assert_eq!(texts(Some(&json!({}))), ("Down 0 B/s, up 0 B/s".into(), "Alerts".into()));
        assert_eq!(texts(None).0, "No connection to the service");
        assert_eq!([rate(999.0), rate(999.9), rate(999_960.0), rate(123_456_789.0)], ["999 B/s", "1.0 kB/s", "1.0 MB/s", "123 MB/s"]);
    }
}
