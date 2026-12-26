// SPDX-License-Identifier: GPL-3.0-or-later

//! Files that only this user may read. Whoever reads the key can act as this PC on paired ones.

use std::fs::{self, File, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;

fn me() -> io::Result<u32> {
    fs::metadata("/proc/self").map(|m| m.uid())
}

/// Makes the folder if needed, and closes it for everyone else.
pub fn folder(dir: &Path) -> io::Result<()> {
    fs::create_dir_all(dir)?;
    let found = fs::metadata(dir)?;
    if found.uid() != me()? {
        return Err(io::Error::new(ErrorKind::PermissionDenied, format!("{} belongs to another user", dir.display())));
    }
    if found.mode() & 0o077 != 0 {
        fs::set_permissions(dir, Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Refuses a file that others may have read or changed.
pub fn read(path: &Path) -> io::Result<Vec<u8>> {
    let mut file = File::open(path)?;
    let found = file.metadata()?;
    let refused = |why: String| Err(io::Error::new(ErrorKind::PermissionDenied, why));
    if found.uid() != me()? {
        return refused("it belongs to another user".into());
    }
    if found.is_file() && found.mode() & 0o077 != 0 {
        return refused(format!(
            "other users of this PC can open it, and it holds the key of this PC. If nobody else used it, run \
             chmod 600 \"{}\" and start Nettle again. Otherwise delete it, and pair your PCs again",
            path.display()
        ));
    }
    let mut content = Vec::new();
    file.read_to_end(&mut content)?;
    Ok(content)
}

/// The file is either the old one or the new one, never half of it.
pub fn write(path: &Path, content: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    folder(dir)?;
    // Made with 0600 from the start.
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(content)?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mode(path: &Path) -> u32 {
        fs::metadata(path).unwrap().mode() & 0o777
    }

    #[test]
    fn nobody_else_can_open_what_is_written() {
        let dir = tempfile::tempdir().unwrap();
        let own = dir.path().join("Nettle");
        fs::create_dir(&own).unwrap();
        fs::set_permissions(&own, Permissions::from_mode(0o755)).unwrap();
        let file = own.join("remote.json");
        write(&file, b"one").unwrap();
        write(&file, b"two").unwrap();
        assert_eq!((mode(&own), mode(&file)), (0o700, 0o600));
        assert_eq!(read(&file).unwrap(), b"two");
        assert_eq!(fs::read_dir(&own).unwrap().count(), 1);
    }

    #[test]
    fn refuses_a_file_that_others_can_open() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("remote.json");
        write(&file, b"key").unwrap();
        for open in [0o604, 0o640, 0o620, 0o644, 0o777] {
            fs::set_permissions(&file, Permissions::from_mode(open)).unwrap();
            let error = read(&file).unwrap_err();
            assert!(error.kind() == ErrorKind::PermissionDenied && error.to_string().contains("chmod 600"), "{open:o}");
        }
        fs::set_permissions(&file, Permissions::from_mode(0o400)).unwrap();
        assert_eq!(read(&file).unwrap(), b"key");
        assert_eq!(read(&dir.path().join("none")).unwrap_err().kind(), ErrorKind::NotFound);
    }
}
