// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle top`: a live view that refreshes every second.

use std::io::{IsTerminal, Write};

use serde_json::json;

use crate::{ask, output};

pub fn is_interactive() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
}

/// Switches to a separate screen without key echo, and puts everything back when dropped.
struct Screen(libc::termios);

impl Screen {
    fn open() -> Result<Self, String> {
        // SAFETY: `saved` is a valid termios for both calls, and stdin is a terminal.
        unsafe {
            let mut saved: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut saved) != 0 {
                return Err("Cannot read the terminal settings".into());
            }
            let mut raw = saved;
            // Ctrl+C then arrives as a key, so the screen is always restored.
            raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::ISIG);
            libc::tcsetattr(0, libc::TCSANOW, &raw);
            print!("\x1b[?1049h\x1b[?25l");
            Ok(Self(saved))
        }
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        print!("\x1b[?25h\x1b[?1049l");
        let _ = std::io::stdout().flush();
        // SAFETY: restores the settings read in `open`.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &self.0) };
    }
}

/// Terminal size as (columns, rows).
fn size() -> (usize, usize) {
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

/// Waits up to a second. Returns true for q, Ctrl+C, or a closed terminal.
fn quit_requested() -> bool {
    let mut fd = libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 };
    let mut key = 0u8;
    // SAFETY: one valid pollfd, and a one-byte buffer for a one-byte read.
    unsafe {
        libc::poll(&mut fd, 1, 1000) > 0
            && (libc::read(0, (&raw mut key).cast(), 1) <= 0 || matches!(key, b'q' | b'Q' | 3))
    }
}

pub fn run() -> Result<(), String> {
    let request = json!({ "cmd": "live" });
    // Report a stopped service before changing the screen.
    let mut tick = ask(&request)?;
    let _screen = Screen::open()?;
    loop {
        let (columns, rows) = size();
        let view = format!("Nettle - press q to quit\n\n{}", output::live(&tick, rows.saturating_sub(6)));
        let mut frame = String::from("\x1b[H");
        for line in view.lines().take(rows.saturating_sub(1)) {
            frame.extend(line.chars().take(columns));
            frame.push_str("\x1b[K\r\n");
        }
        frame.push_str("\x1b[J");
        print!("{frame}");
        std::io::stdout().flush().map_err(|e| e.to_string())?;
        if quit_requested() {
            return Ok(());
        }
        tick = ask(&request)?;
    }
}
