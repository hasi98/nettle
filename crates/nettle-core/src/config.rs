// SPDX-License-Identifier: GPL-3.0-or-later

use std::path::PathBuf;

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

#[derive(Debug, Clone, Copy)]
pub struct RetentionConfig {
    pub usage_1m_days: i64,
    pub usage_1h_days: i64,
    pub connections_days: i64,
    pub alerts_days: i64,
    pub fw_log_days: i64,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        Self {
            usage_1m_days: 7,
            usage_1h_days: 365,
            connections_days: 30,
            alerts_days: 90,
            fw_log_days: 180,
        }
    }
}

#[derive(Debug, Clone)]
pub struct StorageConfig {
    pub db_path: Option<PathBuf>,
    pub flush_interval_secs: u64,
    pub maintenance_interval_secs: u64,
    pub max_connections_per_app_per_day: usize,
    pub retention: RetentionConfig,
}

impl Default for StorageConfig {
    fn default() -> Self {
        Self {
            db_path: None,
            flush_interval_secs: 5,
            maintenance_interval_secs: 3600,
            max_connections_per_app_per_day: 500,
            retention: RetentionConfig::default(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub port: u16,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self { port: 47821 }
    }
}
