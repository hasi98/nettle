// SPDX-License-Identifier: GPL-3.0-or-later

//! App icons of other PCs, kept on disk so that each one is sent only once.

use std::path::PathBuf;
use std::time::Duration;

use base64::prelude::{Engine, BASE64_STANDARD};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{Remote, Result};

const MAX_ICON: usize = 64 * 1024;
/// An app can get a new icon with an update. Until the new one arrives, the old one stays.
const ASK_AGAIN: Duration = Duration::from_secs(30 * 86_400);

/// Never a name that another computer chose.
fn file_name(text: &str) -> String {
    Sha256::digest(text).iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// A PNG of a sensible size, judged by its header.
pub fn is_icon(png: &[u8]) -> bool {
    let side = |at: usize| png.get(at..at + 4).and_then(|b| b.try_into().ok()).map(u32::from_be_bytes);
    let fits = |n: Option<u32>| n.is_some_and(|n| (1..=256).contains(&n));
    png.len() <= MAX_ICON && png.starts_with(b"\x89PNG\r\n\x1a\n") && png.get(12..16) == Some(b"IHDR") && fits(side(16)) && fits(side(20))
}

impl Remote {
    fn icon_folder(&self, id: &str) -> PathBuf {
        self.icons.join(file_name(id))
    }

    /// The icon of an app on a connected PC, as `{"png": base64 or null}`.
    pub async fn icon(&self, id: &str, app: &str) -> Result<Value> {
        let file = self.icon_folder(id).join(format!("{}.png", file_name(app)));
        let saved = std::fs::read(&file).ok().filter(|png| is_icon(png));
        let answer = |png: Option<&[u8]>| json!({ "png": png.map(|p| BASE64_STANDARD.encode(p)) });
        let is_fresh = || file.metadata().and_then(|m| m.modified()).is_ok_and(|t| t.elapsed().is_ok_and(|age| age < ASK_AGAIN));
        if saved.is_some() && is_fresh() {
            return Ok(answer(saved.as_deref()));
        }
        let sent = match self.request(id, &json!({ "cmd": "icon", "app": app })).await {
            Ok(sent) => sent,
            Err(_) if saved.is_some() => return Ok(answer(saved.as_deref())),
            Err(e) => return Err(e),
        };
        let png = sent["png"].as_str().and_then(|p| BASE64_STANDARD.decode(p).ok()).filter(|p| is_icon(p));
        // The device may have been removed in the meantime. Not being able to save only means asking again.
        if let Some(png) = png.as_ref().filter(|_| self.store.read(|d| d.devices.iter().any(|d| d.id == id))) {
            let _ = std::fs::create_dir_all(self.icon_folder(id)).and_then(|()| std::fs::write(&file, png));
        }
        Ok(answer(png.as_deref().or(saved.as_deref())))
    }

    pub(super) fn forget_icons(&self, id: &str) {
        let _ = std::fs::remove_dir_all(self.icon_folder(id));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_only_small_png_pictures() {
        let png = |side: u32| [b"\x89PNG\r\n\x1a\n\0\0\0\x0dIHDR".as_slice(), &side.to_be_bytes(), &side.to_be_bytes()].concat();
        assert!(is_icon(&png(32)) && is_icon(&png(256)));
        assert!(!is_icon(&png(0)) && !is_icon(&png(20_000)) && !is_icon(b"") && !is_icon(b"<svg/>"));
        assert!(!is_icon(&[png(32), vec![0; MAX_ICON]].concat()));
        assert_eq!(file_name("../../x").len(), 32);
    }
}
