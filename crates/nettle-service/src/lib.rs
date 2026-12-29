// SPDX-License-Identifier: GPL-3.0-or-later

pub mod api;
mod auto_rules;
mod modes;
mod priorities;
mod computer_engine;
mod computer_limit;
mod divert;
pub mod emergency;
pub mod lock;
mod policy_check;
mod presets;
mod protection;
mod remote_commands;
pub mod runner;
pub mod service_scm;
mod sites;
mod speed_engine;
mod speed_limits;
mod speed_primitives;
mod speed_snapshot;
pub use nettle_core::capture::is_elevated;
mod lan_windows;
mod device_mdns;
pub mod devices;
