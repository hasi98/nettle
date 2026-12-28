// SPDX-License-Identifier: GPL-3.0-or-later

//! Settings that the service saves as JSON in its own folder.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::Serialize;

const MAX_BYTES: u64 = 8 * 1024 * 1024;

pub fn read<T: Default + DeserializeOwned>(path: &Path) -> Result<T, String> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(T::default()),
        Err(e) => return Err(e.to_string()),
    };
    let mut text = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut text).map_err(|e| e.to_string())?;
    serde_json::from_slice(&text).map_err(|e| e.to_string())
}

/// Leaves the old file as it is unless the new one is complete.
pub fn write(path: &Path, settings: &impl Serialize) -> std::io::Result<()> {
    let new = path.with_extension("json.new");
    match std::fs::remove_file(&new) {
        Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    file.write_all(&serde_json::to_vec_pretty(settings)?)?;
    file.sync_all()?;
    std::fs::rename(&new, path)?;
    path.parent().map_or(Ok(()), |folder| File::open(folder)?.sync_all())
}

/// The settings of one feature. A file that cannot be read counts as switched off, and stays as it is
/// until somebody saves something.
pub struct Stored<T> {
    path: PathBuf,
    pub now: T,
    pub damaged: Option<String>,
}

impl<T: Clone + Default + DeserializeOwned + Serialize> Stored<T> {
    /// `feature` starts a sentence.
    pub fn load(path: PathBuf, feature: &str, check: impl Fn(&T) -> Result<(), String>) -> Self {
        let (now, damaged) = match read(&path).and_then(|now| check(&now).map(|()| now)) {
            Ok(now) => (now, None),
            Err(e) => {
                let error = format!(
                    "{feature} cannot be read, so this is off ({}: {e}). Saving something new replaces the file.",
                    path.display()
                );
                tracing::error!("{error}");
                (T::default(), Some(error))
            }
        };
        Self { path, now, damaged }
    }

    /// Applies and saves new settings, or goes back to the old ones. Turning off never goes back.
    pub fn change(&mut self, new: T, turns_off: bool, apply: impl Fn(&T) -> Result<(), String>) -> Result<(), String> {
        let done = apply(&new)
            .and_then(|()| write(&self.path, &new).map_err(|e| format!("The change could not be saved: {e}")));
        if done.is_ok() {
            self.damaged = None;
        } else if !turns_off {
            let _ = apply(&self.now);
            return done;
        }
        self.now = new;
        done
    }
}
