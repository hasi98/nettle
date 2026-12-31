// SPDX-License-Identifier: GPL-3.0-or-later

//! GitHub Releases update checker and verified NSIS installer launcher.

use std::ffi::OsStr;
use std::io::Write;
use std::os::windows::ffi::OsStrExt;

use futures_util::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};
use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
use windows::core::PCWSTR;

const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/hasi98/nettle/releases/latest";

#[derive(Debug, Deserialize)]
struct GitHubAsset {
    name: String,
    browser_download_url: String,
    size: u64,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    name: Option<String>,
    body: Option<String>,
    html_url: String,
    published_at: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub no_releases_yet: bool,
    pub release_name: String,
    pub release_notes: String,
    pub release_url: String,
    pub published_at: Option<String>,
    pub installer_name: Option<String>,
    pub installer_url: Option<String>,
    pub installer_size: Option<u64>,
    pub sha256sums_url: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct UpdateProgressEvent {
    pub stage: String,
    pub downloaded: u64,
    pub total: Option<u64>,
    pub percent: Option<u8>,
}

fn parse_semver(raw: &str) -> (u64, u64, u64) {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let core = trimmed.split('-').next().unwrap_or(trimmed);
    let mut parts = core.split('.').map(|p| p.parse::<u64>().unwrap_or(0));
    (
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
        parts.next().unwrap_or(0),
    )
}

fn is_allowed_github_url(url: &str) -> bool {
    url.starts_with("https://github.com/hasi98/nettle/")
        || url.starts_with("https://objects.githubusercontent.com/")
        || url.starts_with("https://release-assets.githubusercontent.com/")
}

fn build_http_client() -> Result<reqwest::Client, String> {
    reqwest::Client::builder()
        .user_agent(format!("Nettle-Desktop/{}", env!("CARGO_PKG_VERSION")))
        .timeout(std::time::Duration::from_secs(30))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))
}

pub async fn check_for_updates() -> Result<UpdateCheckResult, String> {
    let current = env!("CARGO_PKG_VERSION").to_string();
    let client = build_http_client()?;

    let resp = client
        .get(GITHUB_LATEST_RELEASE_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|e| format!("Failed to reach GitHub: {e}"))?;

    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(UpdateCheckResult {
            current_version: current.clone(),
            latest_version: current,
            update_available: false,
            no_releases_yet: true,
            release_name: String::new(),
            release_notes: String::new(),
            release_url: "https://github.com/hasi98/nettle/releases".to_string(),
            published_at: None,
            installer_name: None,
            installer_url: None,
            installer_size: None,
            sha256sums_url: None,
        });
    }

    if !resp.status().is_success() {
        return Err(format!("GitHub API returned status {}", resp.status()));
    }

    let release: GitHubRelease = resp
        .json()
        .await
        .map_err(|e| format!("Failed to parse GitHub release JSON: {e}"))?;

    let latest_clean = release
        .tag_name
        .trim()
        .trim_start_matches(['v', 'V'])
        .to_string();
    let update_available = parse_semver(&latest_clean) > parse_semver(&current);

    let installer = release
        .assets
        .iter()
        .find(|a| a.name.to_ascii_lowercase().ends_with("-setup.exe"));

    let sums = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"));

    Ok(UpdateCheckResult {
        current_version: current,
        latest_version: latest_clean,
        update_available,
        no_releases_yet: false,
        release_name: release.name.unwrap_or(release.tag_name),
        release_notes: release.body.unwrap_or_default(),
        release_url: release.html_url,
        published_at: release.published_at,
        installer_name: installer.map(|a| a.name.clone()),
        installer_url: installer.map(|a| a.browser_download_url.clone()),
        installer_size: installer.map(|a| a.size),
        sha256sums_url: sums.map(|a| a.browser_download_url.clone()),
    })
}

fn emit_progress(app: &AppHandle, stage: &str, downloaded: u64, total: Option<u64>) {
    let percent = total.and_then(|t| {
        if t > 0 {
            Some(((downloaded as f64 / t as f64) * 100.0).min(100.0).round() as u8)
        } else {
            None
        }
    });
    let _ = app.emit(
        "nettle:update-progress",
        UpdateProgressEvent {
            stage: stage.to_string(),
            downloaded,
            total,
            percent,
        },
    );
}

fn launch_installer_elevated(path: &std::path::Path) -> Result<(), String> {
    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }
    let verb = to_wide("runas");
    let exe = to_wide(&path.to_string_lossy());
    // Tauri NSIS: keep the existing installation, show progress without the
    // uninstall choice, and restart as the desktop user only after success.
    let args = to_wide("/UPDATE /P /R");
    let res = unsafe {
        ShellExecuteW(
            None,
            PCWSTR(verb.as_ptr()),
            PCWSTR(exe.as_ptr()),
            PCWSTR(args.as_ptr()),
            PCWSTR::null(),
            SW_SHOWNORMAL,
        )
    };
    if (res.0 as isize) <= 32 {
        return Err("Failed to launch installer (UAC cancelled or blocked).".to_string());
    }
    Ok(())
}

pub async fn download_and_install_update(
    app: AppHandle,
    download_url: String,
    asset_name: String,
    sha256sums_url: Option<String>,
) -> Result<(), String> {
    let release = check_for_updates().await?;
    if !release.update_available
        || release.installer_url.as_deref() != Some(download_url.as_str())
        || release.installer_name.as_deref() != Some(asset_name.as_str())
        || release.sha256sums_url != sha256sums_url
        || sha256sums_url.is_none()
    {
        return Err("Select a current Nettle release with a checksum manifest.".into());
    }
    if !is_allowed_github_url(&download_url) {
        return Err("Blocked update URL outside github.com/hasi98/nettle".to_string());
    }
    if let Some(ref sums_url) = sha256sums_url
        && !is_allowed_github_url(sums_url)
    {
        return Err("Blocked checksum URL outside github.com/hasi98/nettle".to_string());
    }

    let safe_name: String = asset_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if safe_name.is_empty() || !safe_name.to_ascii_lowercase().ends_with(".exe") {
        return Err("Invalid installer asset filename".to_string());
    }

    let client = reqwest::Client::builder()
        .user_agent(format!("Nettle-Desktop/{}", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || !is_allowed_github_url(attempt.url().as_str()) {
                return attempt.error("Unexpected update redirect");
            }
            attempt.follow()
        }))
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .map_err(|e| format!("HTTP client error: {e}"))?;

    let update_dir = tempfile::Builder::new()
        .prefix("nettle-update-")
        .tempdir()
        .map_err(|e| format!("Failed to create temp dir: {e}"))?;
    let dest_path = update_dir.path().join(&safe_name);

    emit_progress(&app, "downloading", 0, None);
    let resp = client
        .get(&download_url)
        .send()
        .await
        .map_err(|e| format!("Failed to download installer: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!(
            "Installer download failed with status {}",
            resp.status()
        ));
    }

    let total = resp.content_length();
    let mut file =
        std::fs::File::create(&dest_path).map_err(|e| format!("Failed to create file: {e}"))?;
    let mut hasher = Sha256::new();
    let mut downloaded: u64 = 0;
    let mut stream = resp.bytes_stream();

    while let Some(chunk) = stream.next().await {
        let bytes = chunk.map_err(|e| format!("Download stream error: {e}"))?;
        file.write_all(&bytes)
            .map_err(|e| format!("Disk write error: {e}"))?;
        hasher.update(&bytes);
        downloaded += bytes.len() as u64;
        emit_progress(&app, "downloading", downloaded, total);
    }
    file.flush().map_err(|e| format!("Flush error: {e}"))?;
    drop(file);

    let actual_hex = format!("{:x}", hasher.finalize());

    if let Some(sums_url) = sha256sums_url {
        emit_progress(&app, "verifying", downloaded, total);
        let sums_text = client
            .get(&sums_url)
            .send()
            .await
            .map_err(|e| format!("Failed to download SHA256SUMS.txt: {e}"))?
            .error_for_status()
            .map_err(|e| format!("SHA256SUMS.txt error: {e}"))?
            .text()
            .await
            .map_err(|e| format!("Failed to read SHA256SUMS.txt: {e}"))?;

        let expected = sums_text.lines().find_map(|line| {
            let mut parts = line.split_whitespace();
            let hash = parts.next()?;
            let name = parts.next()?;
            if name.eq_ignore_ascii_case(&asset_name) || name.eq_ignore_ascii_case(&safe_name) {
                Some(hash.to_ascii_lowercase())
            } else {
                None
            }
        });

        if expected.as_deref() != Some(actual_hex.as_str()) {
            let _ = std::fs::remove_file(&dest_path);
            return Err(
                "SHA-256 verification failed or the installer is missing from the manifest.".into(),
            );
        }
    }

    emit_progress(&app, "launching", downloaded, total);
    launch_installer_elevated(&dest_path)?;
    let _ = update_dir.keep();
    app.exit(0);
    Ok(())
}
