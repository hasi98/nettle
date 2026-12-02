// SPDX-License-Identifier: GPL-3.0-or-later

//! Persisted UI settings, OS transparency detection, and optional native window vibrancy.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use tauri::WebviewWindow;
use window_vibrancy::{apply_acrylic, apply_mica, clear_acrylic, clear_mica};
use windows::core::w;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Dark,
    Light,
    System,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSettings {
    pub theme: ThemeMode,
    pub reduce_transparency: bool,
    /// Optional native blur (Mica on Windows 11, Acrylic on Windows 10). Default OFF.
    pub window_vibrancy: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            reduce_transparency: false,
            window_vibrancy: false,
        }
    }
}

pub fn settings_file_path() -> PathBuf {
    let app_data = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    app_data.join("Nettle").join("ui-settings.json")
}

pub fn load_settings() -> UiSettings {
    let path = settings_file_path();
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return UiSettings::default();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

pub fn save_settings(settings: &UiSettings) -> Result<(), String> {
    let path = settings_file_path();
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create settings directory: {e}"))?;
    }
    let json = serde_json::to_string_pretty(settings)
        .map_err(|e| format!("Failed to serialize settings: {e}"))?;
    std::fs::write(&path, json).map_err(|e| format!("Failed to write settings: {e}"))
}

/// Reads Windows HKCU Personalize\EnableTransparency (0 => OS reduce transparency is enabled).
pub fn detect_os_reduce_transparency() -> bool {
    let mut val: u32 = 1;
    let mut size: u32 = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
            w!("EnableTransparency"),
            RRF_RT_REG_DWORD,
            None,
            Some(&mut val as *mut u32 as *mut _),
            Some(&mut size),
        )
    };
    status.is_ok() && val == 0
}

pub fn apply_window_vibrancy(window: &WebviewWindow, enabled: bool, dark: bool) {
    if !enabled {
        let _ = clear_mica(window);
        let _ = clear_acrylic(window);
        return;
    }

    if apply_mica(window, Some(dark)).is_err() {
        let tint = if dark {
            (15, 20, 24, 185)
        } else {
            (244, 248, 246, 185)
        };
        let _ = apply_acrylic(window, Some(tint));
    }
}
