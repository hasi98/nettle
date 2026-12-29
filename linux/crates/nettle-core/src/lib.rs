// SPDX-License-Identifier: GPL-3.0-or-later

#[cfg(not(target_os = "linux"))]
compile_error!("This workspace is Linux-only. The Windows version is in the repository root.");

pub mod accounts;
pub mod aggregator;
pub mod alerts;
pub mod app_id;
pub mod batcher;
pub mod capture;
pub mod config;
pub mod dns;
pub mod firewall;
pub mod geoip;
pub mod mac_vendors;
pub mod paths;
pub mod ports;
pub mod rdns;
pub mod ring_buffer;
pub mod storage;
pub mod usage_labels;
pub mod web;
