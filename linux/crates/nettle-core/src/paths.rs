// SPDX-License-Identifier: GPL-3.0-or-later

//! Where Nettle keeps its files on Linux.

use std::path::PathBuf;

fn from_env(name: &str, default: &str) -> PathBuf {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(default))
}

/// Database, speed limits, and GeoIP files.
pub fn data_dir() -> PathBuf {
    from_env("NETTLE_DATA_DIR", "/var/lib/nettle")
}

/// Socket between the `nettle` command and the `nettled` service.
pub fn socket_path() -> PathBuf {
    from_env("NETTLE_SOCKET", "/run/nettle/nettled.sock")
}

/// Optional settings file.
pub fn config_path() -> PathBuf {
    from_env("NETTLE_CONFIG", "/etc/nettle/config.json")
}
