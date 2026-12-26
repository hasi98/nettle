// SPDX-License-Identifier: GPL-3.0-or-later

//! `remote.json`: saved devices, paired controllers and this PC's key.

use std::io::{ErrorKind, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use base64::prelude::{Engine, BASE64_STANDARD};
use iroh::SecretKey;
use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

use super::{lock, now, other, Access, Kind, Result, ServerInput};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Device {
    /// Random for a server, the endpoint id for a PC.
    pub id: String,
    pub kind: Kind,
    pub name: String,
    /// What the PC calls itself. Empty for a server.
    #[serde(default)]
    pub pc_name: String,
    pub added_at: i64,
    #[serde(default)]
    pub server: Option<ServerInput>,
    /// Where the PC was reached last, for networks that block discovery.
    #[serde(default)]
    pub addresses: Vec<SocketAddr>,
    /// The key of the Nettle service on that PC, if this PC manages it.
    #[serde(default)]
    pub lock_service: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Controller {
    /// The endpoint id.
    pub id: String,
    pub name: String,
    pub access: Access,
    pub paired_at: i64,
    #[serde(default)]
    pub last_seen: Option<i64>,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Data {
    pub host_enabled: bool,
    pub devices: Vec<Device>,
    pub controllers: Vec<Controller>,
    /// UDP port, kept so that paired PCs still find this one without discovery.
    pub port: Option<u16>,
    /// Encrypted by Windows for this user, then base64.
    secret_key: Option<String>,
}

pub struct Store {
    path: PathBuf,
    data: Mutex<Data>,
    /// Set if the file could neither be read nor moved away. Saving would destroy it.
    locked: bool,
    problem: Mutex<Option<String>>,
}

impl Store {
    pub fn open(dir: &Path) -> Self {
        let path = dir.join("remote.json");
        let mut locked = false;
        let mut problem = None;
        let data = match std::fs::read(&path).map(|raw| serde_json::from_slice::<Data>(&raw)) {
            Ok(Ok(data)) => data,
            Err(e) if e.kind() == ErrorKind::NotFound => Data::default(),
            Err(e) => {
                locked = true;
                problem = Some(format!("Nettle cannot read {}, so remote devices cannot be shown or saved: {e}", path.display()));
                Data::default()
            }
            Ok(Err(_)) => {
                let kept = dir.join(format!("remote.damaged-{}.json", now()));
                locked = std::fs::rename(&path, &kept).is_err();
                let kept = if locked { &path } else { &kept };
                problem = Some(format!("The list of remote devices was damaged and could not be read. The old file was kept as {}.", kept.display()));
                Data::default()
            }
        };
        Self { path, data: Mutex::new(data), locked, problem: Mutex::new(problem) }
    }

    pub fn problem(&self) -> Option<String> {
        lock(&self.problem).clone()
    }

    pub fn read<T>(&self, f: impl FnOnce(&Data) -> T) -> T {
        f(&lock(&self.data))
    }

    /// Changes the data in memory only if it could also be saved.
    pub fn update<T>(&self, change: impl FnOnce(&mut Data) -> Result<T>) -> Result<T> {
        if self.locked {
            return Err(other(self.problem().unwrap_or_default()));
        }
        let mut data = lock(&self.data);
        let mut next = data.clone();
        let result = change(&mut next)?;
        self.save(&next).map_err(|e| other(format!("Could not save {}: {e}", self.path.display())))?;
        *data = next;
        Ok(result)
    }

    fn save(&self, data: &Data) -> std::io::Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir)?;
        let mut file = tempfile::NamedTempFile::new_in(dir)?;
        file.write_all(&serde_json::to_vec_pretty(data)?)?;
        file.as_file().sync_all()?;
        file.persist(&self.path)?;
        Ok(())
    }

    /// Who this PC is to other PCs. Created on first use.
    pub fn secret_key(&self) -> Result<SecretKey> {
        if let Some(saved) = self.read(|d| d.secret_key.clone()) {
            let key = BASE64_STANDARD.decode(saved).ok().and_then(|raw| protect(&raw, false).ok());
            if let Some(key) = key.and_then(|k| <[u8; 32]>::try_from(k).ok()) {
                return Ok(SecretKey::from_bytes(&key));
            }
            // For example after Windows was reinstalled or the file came from another PC.
            let kept = self.path.with_file_name(format!("remote.old-key-{}.json", now()));
            std::fs::copy(&self.path, kept).map_err(|e| other(format!("Could not back up {}: {e}", self.path.display())))?;
            *lock(&self.problem) = Some("Windows could not unlock this PC's remote key, so a new one was made. Pair your PCs again.".into());
        }
        let key = SecretKey::generate();
        let saved = protect(&key.to_bytes(), true).map_err(|e| other(format!("Windows could not protect this PC's remote key: {e}")))?;
        self.update(|d| {
            d.secret_key = Some(BASE64_STANDARD.encode(saved));
            Ok(())
        })?;
        Ok(key)
    }
}

/// Encrypts or decrypts with a key that Windows keeps for the current user.
fn protect(data: &[u8], encrypt: bool) -> windows::core::Result<Vec<u8>> {
    let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr().cast_mut() };
    let mut output = CRYPT_INTEGER_BLOB::default();
    // SAFETY: `input` outlives the calls, which only read it. Windows allocates the output, freed once below.
    unsafe {
        if encrypt {
            CryptProtectData(&input, PCWSTR::null(), None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)?;
        } else {
            CryptUnprotectData(&input, None, None, None, None, CRYPTPROTECT_UI_FORBIDDEN, &mut output)?;
        }
        let result = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        LocalFree(Some(HLOCAL(output.pbData.cast())));
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn files(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        names
    }

    #[test]
    fn saves_and_keeps_the_key_encrypted() {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&dir.path().join("Nettle"));
        let key = store.secret_key().unwrap();
        store.update(|d| { d.host_enabled = true; Ok(()) }).unwrap();

        let again = Store::open(&dir.path().join("Nettle"));
        assert!(again.read(|d| d.host_enabled) && again.problem().is_none());
        assert_eq!(again.secret_key().unwrap().to_bytes(), key.to_bytes());
        let saved = BASE64_STANDARD.decode(again.read(|d| d.secret_key.clone()).unwrap()).unwrap();
        assert!(!saved.windows(32).any(|w| w == key.to_bytes()));
        assert_eq!(files(&dir.path().join("Nettle")), ["remote.json"]);
    }

    #[test]
    fn keeps_a_damaged_file_and_says_so() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("remote.json"), "{\"devices\": [oops").unwrap();
        let store = Store::open(dir.path());
        assert!(store.problem().unwrap().contains("remote.damaged-"));
        store.update(|d| { d.port = Some(1); Ok(()) }).unwrap();
        let names = files(dir.path());
        assert!(names.len() == 2 && names[0].starts_with("remote.damaged-"), "{names:?}");
        assert_eq!(std::fs::read_to_string(dir.path().join(&names[0])).unwrap(), "{\"devices\": [oops");
    }

    #[test]
    fn never_replaces_a_file_it_could_not_read() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("remote.json")).unwrap();
        let store = Store::open(dir.path());
        assert!(store.problem().is_some());
        assert!(store.update(|_| Ok(())).is_err());
    }

    #[test]
    fn a_failed_save_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("Nettle"), "a file where the folder should be").unwrap();
        let store = Store { path: dir.path().join("Nettle").join("remote.json"), data: Mutex::default(), locked: false, problem: Mutex::default() };
        assert!(store.update(|d| { d.host_enabled = true; Ok(()) }).is_err());
        assert!(!store.read(|d| d.host_enabled));
    }

    #[test]
    fn a_key_from_another_pc_is_replaced_without_losing_the_devices() {
        let dir = tempfile::tempdir().unwrap();
        let text = r#"{"secret_key":"bm90IGEga2V5","controllers":[{"id":"x","name":"Laptop","access":"view","paired_at":1}]}"#;
        std::fs::write(dir.path().join("remote.json"), text).unwrap();
        let store = Store::open(dir.path());
        let key = store.secret_key().unwrap();
        assert!(store.problem().unwrap().contains("Pair your PCs again"));
        assert_eq!(store.read(|d| d.controllers.len()), 1);
        assert_eq!(Store::open(dir.path()).secret_key().unwrap().to_bytes(), key.to_bytes());
        assert_eq!(files(dir.path()).len(), 2);
    }
}
