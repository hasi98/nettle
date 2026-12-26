// SPDX-License-Identifier: GPL-3.0-or-later

//! Saves tables as CSV files. The page suggests a name, and only the dialog decides where.

use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;

use gtk::prelude::*;
use tauri::async_runtime::Sender;

const MAX_BYTES: usize = 64 * 1024 * 1024;

fn checked(name: &str) -> Result<&str, String> {
    let plain = |c: char| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ');
    let good = name.len() <= 100
        && name.strip_suffix(".csv").is_some_and(|stem| stem.starts_with(|c: char| c.is_ascii_alphanumeric()))
        && name.chars().all(plain);
    good.then_some(name).ok_or_else(|| "This file name is not allowed.".into())
}

enum Choice {
    Cancelled,
    File(PathBuf),
    /// For example a network place that has no path here.
    NoPath,
}

/// Must run on the main thread. Every way to close the dialog ends in one `answer`.
fn ask_where(parent: Option<&gtk::ApplicationWindow>, name: &str, answer: Sender<Choice>) {
    let dialog = gtk::FileChooserNative::new(
        Some("Save as CSV"),
        parent,
        gtk::FileChooserAction::Save,
        Some("Save"),
        Some("Cancel"),
    );
    let filter = gtk::FileFilter::new();
    filter.set_name(Some("CSV files"));
    filter.add_pattern("*.csv");
    dialog.add_filter(filter);
    dialog.set_current_name(name);
    dialog.set_do_overwrite_confirmation(true);
    dialog.set_modal(true);
    // Nothing else holds the dialog while it is open.
    let open = Rc::new(RefCell::new(None));
    let held = Rc::clone(&open);
    dialog.connect_response(move |dialog, response| {
        let choice = match (response, dialog.filename()) {
            (gtk::ResponseType::Accept, Some(path)) => Choice::File(path),
            (gtk::ResponseType::Accept, None) => Choice::NoPath,
            _ => Choice::Cancelled,
        };
        let _ = answer.try_send(choice);
        held.take();
    });
    dialog.show();
    open.replace(Some(dialog));
}

/// Returns false when the user cancels.
#[tauri::command]
pub async fn save_csv(window: tauri::WebviewWindow, name: String, text: String) -> Result<bool, String> {
    let name = checked(&name)?.to_string();
    if text.len() > MAX_BYTES {
        return Err("This table is too large to save.".into());
    }
    let (answer, mut chosen) = tauri::async_runtime::channel(1);
    let owner = window.clone();
    window
        .run_on_main_thread(move || ask_where(owner.gtk_window().ok().as_ref(), &name, answer))
        .map_err(|e| format!("Could not open the Save dialog: {e}"))?;
    match chosen.recv().await {
        Some(Choice::File(path)) => tauri::async_runtime::spawn_blocking(move || std::fs::write(path, text))
            .await
            .map_err(|e| e.to_string())?
            .map(|()| true)
            .map_err(|e| format!("Could not save the file: {e}")),
        Some(Choice::NoPath) => Err("Nettle cannot save there. Choose a folder on this computer.".into()),
        Some(Choice::Cancelled) => Ok(false),
        None => Err("Could not open the Save dialog.".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::checked;

    #[test]
    fn suggests_only_plain_csv_names() {
        for good in ["nettle-usage-2026-12-24.csv", "Open ports.csv", "a.csv"] {
            assert_eq!(checked(good), Ok(good));
        }
        let long = format!("{}.csv", "a".repeat(100));
        for bad in ["", ".csv", "..csv", ".hidden.csv", "../x.csv", "a/b.csv", "a\\b.csv", "a.sh", "a\n.csv", "é.csv", &long] {
            assert!(checked(bad).is_err(), "{bad:?}");
        }
    }
}
