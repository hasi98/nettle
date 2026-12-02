// SPDX-License-Identifier: GPL-3.0-or-later

#[derive(Debug, Clone)]
pub struct CaptureConfig {
    pub session_name: String,
    /// Exclude loopback traffic (`127.0.0.0/8` and `::1`). Enabled by default.
    pub exclude_loopback: bool,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            session_name: "NettleEtwSession".to_string(),
            exclude_loopback: true,
        }
    }
}
