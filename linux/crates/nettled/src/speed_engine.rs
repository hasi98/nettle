// SPDX-License-Identifier: GPL-3.0-or-later

//! Per-app shaping engine. Placeholder: `speed_limits.rs` already validates, saves, and restores
//! limits, and will drive this once the kernel side exists (stage 4 of `docs/PLAN.md`).

const UNAVAILABLE: &str = "Speed limits are not available on Linux yet.";

pub struct EngineRule {
    pub exe_path: String,
    pub group_id: Option<i64>,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

pub struct Engine;

impl Engine {
    pub fn start(_rules: Vec<EngineRule>) -> Result<Self, String> {
        Err(UNAVAILABLE.into())
    }

    pub fn is_running(&self) -> bool {
        false
    }

    pub fn warning(&self) -> Option<String> {
        None
    }
}

impl Drop for Engine {
    /// `speed_limits.rs` stops shaping by dropping the engine. The real one detaches here.
    fn drop(&mut self) {}
}

pub fn available() -> Result<(), String> {
    Err(UNAVAILABLE.into())
}
