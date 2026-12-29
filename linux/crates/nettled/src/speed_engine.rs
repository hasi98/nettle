// SPDX-License-Identifier: GPL-3.0-or-later

//! Connects `speed_limits.rs` to the kernel rules. Dropping the engine removes every limit.

use std::sync::Arc;

use crate::enforce::Enforcer;

#[derive(Debug, Clone)]
pub struct EngineRule {
    pub exe_path: String,
    /// The number of the app, or of the group whose apps share one limit.
    pub owner: i64,
    pub upload_bps: Option<u64>,
    pub download_bps: Option<u64>,
}

pub struct Engine(Arc<Enforcer>);

impl Engine {
    pub fn start(enforcer: Arc<Enforcer>, rules: Vec<EngineRule>) -> Result<Self, String> {
        // Created first, so a partial failure is undone when it drops.
        let engine = Self(enforcer);
        engine.0.set_limits(rules)?;
        Ok(engine)
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Err(error) = self.0.set_limits(Vec::new()) {
            tracing::error!(%error, "Could not remove speed limits");
        }
    }
}
