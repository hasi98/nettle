// SPDX-License-Identifier: GPL-3.0-or-later

//! Nettle's privileged Linux service.

pub mod alerts;
pub mod allowance;
pub mod api;
pub mod automatic;
pub mod capture;
pub mod check;
pub mod device_mdns;
pub mod devices;
pub mod dns_packet;
pub mod enforce;
pub mod history;
pub mod lan;
pub mod live;
pub mod lock;
pub mod lock_file;
pub mod lock_requests;
pub mod metrics;
pub mod plan;
pub mod ports;
pub mod protection;
pub mod recent;
pub mod rules;
pub mod service;
pub mod settings_file;
pub mod shield;
pub mod sites;
pub mod speed_engine;
pub mod speed_limits;
pub mod speed_primitives;
pub mod who;

pub fn now_utc_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
