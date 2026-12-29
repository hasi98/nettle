// SPDX-License-Identifier: GPL-3.0-or-later

//! Persisted UI settings, OS transparency detection, and optional native window vibrancy.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tauri::WebviewWindow;
use window_vibrancy::{apply_acrylic, apply_mica, clear_acrylic, clear_mica};
use windows::core::w;
use windows::Win32::System::Registry::{RegGetValueW, HKEY_CURRENT_USER, RRF_RT_REG_DWORD};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ThemeMode {
    Dark,
    Light,
    #[default]
    System,
}

pub fn light_window_theme(theme: &ThemeMode) -> bool {
    match theme {
        ThemeMode::Light => true,
        ThemeMode::Dark => false,
        ThemeMode::System => {
            let mut value: u32 = 0;
            let mut size = std::mem::size_of::<u32>() as u32;
            unsafe {
                RegGetValueW(
                    HKEY_CURRENT_USER,
                    w!("Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize"),
                    w!("AppsUseLightTheme"),
                    RRF_RT_REG_DWORD,
                    None,
                    Some(&mut value as *mut u32 as *mut _),
                    Some(&mut size),
                )
            }.is_err() || value != 0
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AccentColor {
    #[default]
    Emerald,
    Ocean,
    Indigo,
    Teal,
    Amber,
    Rose,
}

fn default_true() -> bool {
    true
}

fn default_mode_effects() -> String {
    "subtle".into()
}

fn default_toast_secs() -> u32 {
    7
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UiSettings {
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default)]
    pub accent_color: AccentColor,
    pub reduce_transparency: bool,
    /// Optional native blur (Mica on Windows 11, Acrylic on Windows 10). Default OFF.
    pub window_vibrancy: bool,
    #[serde(default = "default_true")]
    pub reverse_dns_enabled: bool,
    #[serde(default = "default_true")]
    pub geoip_auto_download: bool,
    #[serde(default)]
    pub autostart_prompted: bool,
    #[serde(default = "default_true")]
    pub desktop_notifications_enabled: bool,
    #[serde(default = "default_true")]
    pub mode_notifications: bool,
    #[serde(default = "default_mode_effects")]
    pub mode_effects: String,
    #[serde(default = "default_toast_secs")]
    pub notification_duration_secs: u32,
    #[serde(default = "default_true")]
    pub auto_check_updates: bool,
    #[serde(default)]
    pub binary_units: bool,
}

impl Default for UiSettings {
    fn default() -> Self {
        Self {
            theme: ThemeMode::default(),
            accent_color: AccentColor::Emerald,
            reduce_transparency: false,
            window_vibrancy: false,
            reverse_dns_enabled: true,
            geoip_auto_download: true,
            autostart_prompted: false,
            desktop_notifications_enabled: true,
            mode_notifications: true,
            mode_effects: default_mode_effects(),
            notification_duration_secs: 7,
            auto_check_updates: true,
            binary_units: false,
        }
    }
}

pub fn settings_file_path() -> PathBuf {
    let app_data = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    app_data.join("Nettle").join("ui-settings.json")
}

/// Privacy choices as `nettle-service` reads them. Mirrors `EnrichmentConfigFile` in
/// `nettle-service/src/runner.rs`: a missing or invalid file means both are enabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnrichmentConfig {
    reverse_dns_enabled: bool,
    geoip_auto_download: bool,
}

fn enrichment_file_path() -> PathBuf {
    std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
        .join("Nettle")
        .join("enrichment.json")
}

fn load_enrichment(path: &Path) -> EnrichmentConfig {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or(EnrichmentConfig {
            reverse_dns_enabled: true,
            geoip_auto_download: true,
        })
}

/// The privacy choices that the service has to change, or `None` if it uses them already.
pub fn wanted_enrichment(settings: &UiSettings) -> Option<EnrichmentConfig> {
    changed_enrichment(&enrichment_file_path(), settings)
}

fn changed_enrichment(path: &Path, settings: &UiSettings) -> Option<EnrichmentConfig> {
    let wanted = EnrichmentConfig {
        reverse_dns_enabled: settings.reverse_dns_enabled,
        geoip_auto_download: settings.geoip_auto_download,
    };
    (load_enrichment(path) != wanted).then_some(wanted)
}

pub fn load_settings() -> UiSettings {
    let mut settings: UiSettings = std::fs::read_to_string(settings_file_path())
        .ok()
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .unwrap_or_default();
    // Show what the service actually uses, not what this user last asked for.
    let enrichment = load_enrichment(&enrichment_file_path());
    settings.reverse_dns_enabled = enrichment.reverse_dns_enabled;
    settings.geoip_auto_download = enrichment.geoip_auto_download;
    settings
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn follows_windows_unless_a_theme_was_saved() {
        let defaults = UiSettings::default();
        assert_eq!(defaults.theme, ThemeMode::System);
        let mut saved = serde_json::to_value(defaults).unwrap();
        saved.as_object_mut().unwrap().remove("theme");
        assert_eq!(serde_json::from_value::<UiSettings>(saved.clone()).unwrap().theme, ThemeMode::System);
        for (mode, light) in [("light", true), ("dark", false)] {
            saved["theme"] = mode.into();
            let settings: UiSettings = serde_json::from_value(saved.clone()).unwrap();
            assert_eq!(light_window_theme(&settings.theme), light);
        }
    }

    #[test]
    fn asks_the_service_only_for_a_change_of_the_privacy_choices() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("enrichment.json");
        let on = UiSettings::default();
        let off = UiSettings { reverse_dns_enabled: false, ..on.clone() };
        // Both are on without a file, and with a damaged one.
        assert!(changed_enrichment(&path, &on).is_none());
        std::fs::write(&path, "not json").unwrap();
        assert!(changed_enrichment(&path, &on).is_none());
        let wanted = changed_enrichment(&path, &off).unwrap();
        std::fs::write(&path, serde_json::to_string(&wanted).unwrap()).unwrap();
        assert!(changed_enrichment(&path, &off).is_none() && changed_enrichment(&path, &on).is_some());
    }
}
