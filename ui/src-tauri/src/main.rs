// Prevents additional console window on Windows in release, DO NOT REMOVE!!
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

#[cfg(feature = "portable")]
mod portable;

fn main() {
    #[cfg(feature = "portable")]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--monitor-parent")) {
        return portable::run();
    }
    ui_lib::run()
}
