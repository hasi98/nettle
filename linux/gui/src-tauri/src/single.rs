// SPDX-License-Identifier: GPL-3.0-or-later

//! Only one Nettle window for each user. A second start asks the first one to show itself.

use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

const SHOW: u8 = b's';

pub enum Start {
    First(First),
    /// Another Nettle runs and was told to show its window.
    Second,
    /// No private folder to check in, so just start.
    Unchecked,
}

pub struct First {
    listener: UnixListener,
    /// Held until the process ends, also when it crashes.
    _lock: File,
}

/// `folder` must be private to the user.
pub fn start(folder: Option<&Path>, show: bool) -> Start {
    let Some(folder) = folder else { return Start::Unchecked };
    let socket = folder.join("nettle-gui.sock");
    let Ok(lock) = File::options().create(true).write(true).truncate(false).open(folder.join("nettle-gui.lock")) else {
        return Start::Unchecked;
    };
    match lock.try_lock() {
        Ok(()) => {
            let _ = std::fs::remove_file(&socket);
            match UnixListener::bind(&socket) {
                Ok(listener) => Start::First(First { listener, _lock: lock }),
                Err(_) => Start::Unchecked,
            }
        }
        Err(std::fs::TryLockError::WouldBlock) => {
            if show {
                tell(&socket);
            }
            Start::Second
        }
        Err(std::fs::TryLockError::Error(_)) => Start::Unchecked,
    }
}

fn tell(socket: &Path) {
    // The first one may have started just now.
    for _ in 0..20 {
        if UnixStream::connect(socket).and_then(|mut s| s.write_all(&[SHOW])).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

impl First {
    pub fn listen(self, show: impl Fn() + Send + 'static) {
        std::thread::spawn(move || {
            // Moves all of it in. The closure would otherwise take only the listener and drop the lock.
            let first = self;
            for stream in first.listener.incoming() {
                let Ok(mut stream) = stream else {
                    std::thread::sleep(Duration::from_millis(500));
                    continue;
                };
                let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                let mut message = [0];
                if stream.read_exact(&mut message).is_ok() && message == [SHOW] {
                    show();
                }
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    #[test]
    fn the_second_start_shows_the_first() {
        let dir = tempfile::tempdir().unwrap();
        // Left behind by a crash.
        drop(UnixListener::bind(dir.path().join("nettle-gui.sock")).unwrap());
        let Start::First(first) = start(Some(dir.path()), true) else { panic!("should be the first") };
        let (tx, shown) = channel();
        first.listen(move || tx.send(()).unwrap());
        assert!(matches!(start(Some(dir.path()), false), Start::Second));
        assert!(shown.recv_timeout(Duration::from_millis(200)).is_err());
        assert!(matches!(start(Some(dir.path()), true), Start::Second));
        assert!(shown.recv_timeout(Duration::from_secs(5)).is_ok());
        assert!(matches!(start(None, true), Start::Unchecked));
    }
}
