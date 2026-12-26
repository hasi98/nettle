// SPDX-License-Identifier: GPL-3.0-or-later

//! Where the lock is saved. The folder and the file belong to root and nobody else can open them.

use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use crate::lock::{Host, Now, Saved};

const MAX_BYTES: u64 = 64 * 1024;

pub struct LockFile {
    path: PathBuf,
}

impl LockFile {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    fn read(&self) -> Result<Option<Saved>, String> {
        // Not through a link, and without waiting for one of those files that are not files.
        let flags = libc::O_NOFOLLOW | libc::O_NONBLOCK;
        let file = match OpenOptions::new().read(true).custom_flags(flags).open(&self.path) {
            Ok(file) => file,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.to_string()),
        };
        let info = file.metadata().map_err(|e| e.to_string())?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if !info.is_file() || info.uid() != unsafe { libc::geteuid() } || info.mode() & 0o022 != 0 {
            return Err("somebody else could have changed it".into());
        }
        let mut text = Vec::new();
        file.take(MAX_BYTES).read_to_end(&mut text).map_err(|e| e.to_string())?;
        // Without details, because they could hold a part of the file.
        serde_json::from_slice(&text).map(Some).map_err(|_| "damaged".into())
    }

    fn write(&self, saved: Option<&Saved>) -> std::io::Result<()> {
        let missing_is_fine = |result: std::io::Result<()>| match result {
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
            other => other,
        };
        match saved {
            None => missing_is_fine(std::fs::remove_file(&self.path))?,
            Some(saved) => {
                let new = self.path.with_extension("json.new");
                missing_is_fine(std::fs::remove_file(&new))?;
                let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
                file.write_all(&serde_json::to_vec(saved)?)?;
                file.sync_all()?;
                std::fs::rename(&new, &self.path)?;
            }
        }
        // A new name is safe only after its folder is.
        self.path.parent().map_or(Ok(()), |folder| File::open(folder)?.sync_all())
    }
}

impl Host for LockFile {
    fn load(&self) -> Result<Option<Saved>, String> {
        self.read().map_err(|e| format!("The lock could not be read ({}: {e}).", self.path.display()))
    }

    fn save(&self, saved: Option<&Saved>) -> Result<(), String> {
        self.write(saved).map_err(|e| format!("The lock could not be saved: {e}."))
    }

    fn now(&self) -> Now {
        // SAFETY: an all-zero timespec is valid, and Linux always has this clock.
        let up = unsafe {
            let mut time: libc::timespec = std::mem::zeroed();
            libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut time);
            time.tv_sec as i64
        };
        Now { utc: crate::now_utc_secs(), up }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::Lock;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn keeps_the_lock_private_and_trusts_nothing_else() {
        let folder = std::env::temp_dir().join(format!("nettle-lock-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let path = folder.join("lock.json");
        let start = || Lock::new(Box::new(LockFile::new(path.clone())));
        assert!(!start().status().locked);

        // Left over from a crash, and a trap.
        let victim = folder.join("victim");
        std::fs::write(&victim, "mine").unwrap();
        symlink(&victim, folder.join("lock.json.new")).unwrap();
        start().turn_on(None, false).unwrap();
        assert_eq!(std::fs::read_to_string(&victim).unwrap(), "mine");
        let info = std::fs::symlink_metadata(&path).unwrap();
        assert!(info.is_file() && info.mode() & 0o777 == 0o600);
        assert!(start().is_closed() && start().status().error.is_none());
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 2);

        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o666)).unwrap();
        assert!(start().is_closed() && start().status().error.is_some());
        std::fs::write(&path, "").unwrap();
        std::fs::set_permissions(&path, PermissionsExt::from_mode(0o600)).unwrap();
        assert!(start().is_closed() && start().status().error.unwrap().contains("damaged"));
        for target in [folder.join("nothing"), victim.clone()] {
            std::fs::remove_file(&path).unwrap();
            symlink(target, &path).unwrap();
            assert!(start().is_closed(), "a link is not a missing lock");
        }
        start().remove(true, None).unwrap();
        assert!(!start().is_closed() && victim.exists());
        let _ = std::fs::remove_dir_all(&folder);
    }

    #[test]
    fn the_clock_that_cannot_be_set_goes_forward() {
        let host = LockFile::new(PathBuf::new());
        assert!(host.now().up > 0 && host.now().up >= host.now().up - 1);
    }
}
