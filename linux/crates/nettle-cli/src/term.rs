// SPDX-License-Identifier: GPL-3.0-or-later

//! Everything that talks to the terminal or the C library directly.

use std::io::{BufRead, IsTerminal, Read, Write};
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

pub fn stdin_is_terminal() -> bool {
    std::io::stdin().is_terminal()
}

pub fn is_root() -> bool {
    // SAFETY: geteuid has no preconditions and cannot fail.
    unsafe { libc::geteuid() == 0 }
}

pub fn is_interactive() -> bool {
    stdin_is_terminal() && stdout_is_terminal()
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

/// With `on_stop`, a flag is set instead of ending the program.
fn on_stop_signals(handler: libc::sighandler_t) {
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT, libc::SIGQUIT] {
        // SAFETY: the handler is the default one, or `on_stop`, which does nothing but set a flag.
        unsafe { libc::signal(signal, handler) };
    }
}

fn catch_stop_signals() {
    on_stop_signals(on_stop as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t);
}

/// Reads keys without showing them, and puts the terminal back when dropped.
struct Hidden(libc::termios);

impl Hidden {
    fn start() -> Result<Self, String> {
        // SAFETY: `saved` is a valid termios for both calls, and stdin is a terminal.
        unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut saved) != 0 {
                return Err("Cannot read the terminal settings".into());
            }
            catch_stop_signals();
            let mut raw = saved;
            // Ctrl+C then arrives as a key, so the terminal is always put back.
            raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ECHONL | libc::ISIG);
            raw.c_cc[libc::VMIN] = 1;
            raw.c_cc[libc::VTIME] = 0;
            if libc::tcsetattr(0, libc::TCSAFLUSH, &raw) != 0 {
                return Err("Cannot hide what you type".into());
            }
            Ok(Self(saved))
        }
    }

    /// One byte. `None` when the terminal is gone or the program was asked to stop.
    fn key(&self) -> Option<u8> {
        let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
        let mut key = 0u8;
        loop {
            // SAFETY: one valid pollfd, and a buffer of one byte.
            let ready = unsafe { libc::poll(&mut fd, 1, 1000) };
            if STOP.load(Ordering::Relaxed) {
                return None;
            }
            if ready > 0 {
                // SAFETY: as above.
                return (unsafe { libc::read(0, std::ptr::from_mut(&mut key).cast(), 1) } == 1).then_some(key);
            }
        }
    }
}

impl Drop for Hidden {
    fn drop(&mut self) {
        // SAFETY: restores the settings read in `start`.
        unsafe { libc::tcsetattr(0, libc::TCSAFLUSH, &self.0) };
        on_stop_signals(libc::SIG_DFL);
        eprintln!();
    }
}

const NOTHING_ENTERED: &str = "No passcode was entered. Nothing was changed.";
const MAX_LINE: usize = 4096;

/// Asks for a passcode without showing it. When standard input is no terminal, reads one line from it.
pub fn read_secret(prompt: &str) -> Result<String, String> {
    let bytes = if stdin_is_terminal() {
        let hidden = Hidden::start()?;
        eprint!("{prompt}");
        type_line(|| hidden.key())
    } else {
        // The same buffer every time, so that a second passcode finds the second line.
        let mut line = Vec::new();
        let read = std::io::stdin().lock().take(MAX_LINE as u64).read_until(b'\n', &mut line);
        read.map_err(|e| format!("Cannot read the passcode: {e}"))?;
        let line = line.strip_suffix(b"\n").unwrap_or(&line);
        Some(line.strip_suffix(b"\r").unwrap_or(line).to_vec())
    };
    let text = String::from_utf8(bytes.unwrap_or_default()).map_err(|_| "The passcode is not valid text.")?;
    if text.is_empty() { Err(NOTHING_ENTERED.into()) } else { Ok(text) }
}

/// Collects keys until Enter. `None` when the person gives up with Ctrl+C or Ctrl+D.
fn type_line(mut key: impl FnMut() -> Option<u8>) -> Option<Vec<u8>> {
    let mut line: Vec<u8> = Vec::new();
    loop {
        match key()? {
            b'\r' | b'\n' => return Some(line),
            0x03 | 0x04 => return None,
            // Backspace takes a whole character, which can be several bytes.
            0x08 | 0x7f => while line.pop().is_some_and(|byte| byte & 0xc0 == 0x80) {},
            // Ctrl+U
            0x15 => line.clear(),
            byte if line.len() < MAX_LINE => line.push(byte),
            _ => {}
        }
    }
}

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
        let resize = on_resize as extern "C" fn(libc::c_int) as *const () as libc::sighandler_t;
        // SAFETY: `saved` is a valid termios for both calls, and stdin is a terminal. The signal
        // handlers do nothing but set a flag.
        let saved = unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut saved) != 0 {
                return Err("Cannot read the terminal settings".into());
            }
            catch_stop_signals();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_passcode_can_be_corrected_or_given_up() {
        let line = |keys: &[u8]| {
            let mut keys = keys.iter().copied();
            type_line(move || keys.next()).map(|l| String::from_utf8(l).unwrap())
        };
        assert_eq!(line(b"secret1\nmore").as_deref(), Some("secret1"));
        assert_eq!(line("grüü\u{7f}n\r".as_bytes()).as_deref(), Some("grün"));
        assert_eq!(line(b"\x7f\x08wrong\x15right\n").as_deref(), Some("right"));
        assert_eq!((line(b"secret\x03"), line(b"secret\x04"), line(b"secret")), (None, None, None));
    }
}
