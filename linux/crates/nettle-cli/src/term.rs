// SPDX-License-Identifier: GPL-3.0-or-later

//! Everything that talks to the terminal or the C library directly.

use std::io::{IsTerminal, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

pub struct LocalTime {
    pub year: i32,
    pub month: i32,
    pub day: i32,
    pub hour: i32,
    pub minute: i32,
    pub second: i32,
}

pub fn local_time(utc: i64) -> LocalTime {
    // SAFETY: both pointers are valid for the call, and an all-zero `tm` is a valid value.
    let t = unsafe {
        let mut t: libc::tm = std::mem::zeroed();
        libc::localtime_r(&utc, &mut t);
        t
    };
    LocalTime {
        year: t.tm_year + 1900,
        month: t.tm_mon + 1,
        day: t.tm_mday,
        hour: t.tm_hour,
        minute: t.tm_min,
        second: t.tm_sec,
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

pub fn stdout_is_terminal() -> bool {
    std::io::stdout().is_terminal()
}

pub fn stderr_is_terminal() -> bool {
    std::io::stderr().is_terminal()
}

pub fn is_interactive() -> bool {
    std::io::stdin().is_terminal() && stdout_is_terminal()
}

/// Terminal size as (columns, rows).
pub fn size() -> (usize, usize) {
    // SAFETY: TIOCGWINSZ fills the winsize it is given.
    let size = unsafe {
        let mut size: libc::winsize = std::mem::zeroed();
        libc::ioctl(1, libc::TIOCGWINSZ, &mut size);
        size
    };
    if size.ws_col == 0 || size.ws_row == 0 {
        (80, 24)
    } else {
        (size.ws_col.into(), size.ws_row.into())
    }
}

fn milliseconds(time: Duration) -> libc::c_int {
    // One more, so that a wait never ends just before its time.
    time.as_millis().min(60_000) as libc::c_int + 1
}

/// Waits, and returns true as soon as nobody reads our output any more, for example after
/// `nettle connections --follow | head -1`.
pub fn reader_left(time: Duration) -> bool {
    // With no events to wait for, only a closed or broken output ends the wait early.
    let mut fd = libc::pollfd { fd: 1, events: 0, revents: 0 };
    // SAFETY: one valid pollfd.
    unsafe { libc::poll(&mut fd, 1, milliseconds(time)) > 0 }
}

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_stop(_: libc::c_int) {
    STOP.store(true, Ordering::Relaxed);
}

/// Only here to end the wait for a key, so that a resized window is drawn again at once.
extern "C" fn on_resize(_: libc::c_int) {}

/// Switches to a separate screen without key echo, and puts everything back when dropped.
pub struct Screen(libc::termios);

pub enum Input {
    Keys(Vec<u8>),
    Nothing,
    /// The terminal is gone, or the program was asked to stop.
    Closed,
}

impl Screen {
    pub fn open() -> Result<Self, String> {
        let stop = on_stop as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
        let resize = on_resize as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
        // SAFETY: `saved` is a valid termios for both calls, and stdin is a terminal. The signal
        // handlers do nothing but set a flag.
        let saved = unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut saved) != 0 {
                return Err("Cannot read the terminal settings".into());
            }
            for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
                libc::signal(signal, stop);
            }
            libc::signal(libc::SIGWINCH, resize);
            let mut raw = saved;
            // Ctrl+C then arrives as a key, so the screen is always restored.
            raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            libc::tcsetattr(0, libc::TCSANOW, &raw);
            saved
        };
        let screen = Self(saved);
        // A separate screen, no cursor, and no wrapping of lines that are too long.
        screen.draw("\x1b[?1049h\x1b[?25l\x1b[?7l")?;
        Ok(screen)
    }

    pub fn draw(&self, text: &str) -> Result<(), String> {
        let mut out = std::io::stdout().lock();
        out.write_all(text.as_bytes()).and_then(|()| out.flush()).map_err(|e| e.to_string())
    }

    pub fn wait(&self, time: Duration) -> Input {
        let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        let mut keys = [0u8; 64];
        // SAFETY: one valid pollfd, and a buffer of the size given to `read`.
        let (ready, read) = unsafe {
            let ready = libc::poll(&mut fd, 1, milliseconds(time));
            let read = if ready > 0 { libc::read(0, keys.as_mut_ptr().cast(), keys.len()) } else { 0 };
            (ready, read)
        };
        if STOP.load(Ordering::Relaxed) {
            return Input::Closed;
        }
        match (ready, usize::try_from(read)) {
            (1.., Ok(0) | Err(_)) => Input::Closed,
            (1.., Ok(n)) => Input::Keys(keys[..n].to_vec()),
            _ => Input::Nothing,
        }
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        let _ = self.draw("\x1b[?7h\x1b[?25h\x1b[?1049l");
        // SAFETY: restores the settings read in `open`. Keys typed meanwhile are not for the shell.
        unsafe {
            libc::tcflush(0, libc::TCIFLUSH);
            libc::tcsetattr(0, libc::TCSANOW, &self.0);
        }
    }
}
