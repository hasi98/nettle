// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle`: the command-line interface to the `nettled` service.

// Arguments are parsed but not used until the service exists. Remove in stage 3.
#![allow(dead_code)]

use std::process::ExitCode;

use clap::{Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "nettle", version, about = "See and control your network traffic, per app")]
struct Cli {
    /// Print JSON instead of a table
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Clone, Copy, ValueEnum)]
enum Direction {
    In,
    Out,
    Both,
}

#[derive(Subcommand)]
enum Command {
    /// Show whether the service is running and what it is enforcing
    Status,
    /// Live full-screen view of apps and speeds
    Top,
    /// List apps and today's traffic
    Apps,
    /// Show traffic history
    Usage {
        app: Option<String>,
        #[arg(long, default_value_t = 1)]
        days: u32,
    },
    /// List connections, with host and country
    Connections { app: Option<String> },
    /// Block an app's network access
    Block {
        app: String,
        #[arg(long, value_enum, default_value = "both")]
        direction: Direction,
        /// Unblock automatically, for example 30m or 2h
        #[arg(long = "for", value_name = "TIME")]
        duration: Option<String>,
    },
    /// Remove an app's block
    Unblock { app: String },
    /// List firewall rules
    Rules,
    /// Limit an app's speed, for example --down 512K. Use --off to remove the limit
    Limit {
        app: String,
        #[arg(long)]
        down: Option<String>,
        #[arg(long)]
        up: Option<String>,
        #[arg(long, conflicts_with_all = ["down", "up"])]
        off: bool,
    },
    /// List speed limits
    Limits,
    /// List devices on the local network
    Devices {
        /// Scan now instead of showing the last results
        #[arg(long)]
        scan: bool,
    },
    /// Show recent alerts
    Alerts {
        /// Keep running and print new alerts as they arrive
        #[arg(long)]
        follow: bool,
    },
    /// Show data plan usage
    Plan,
    /// Remove every Nettle firewall rule and speed limit
    Panic,
}

fn main() -> ExitCode {
    let _cli = Cli::parse();
    // Commands are added stage by stage; see linux/docs/PLAN.md.
    eprintln!("nettle: this command is not available yet.");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn command_definitions_are_valid() {
        Cli::command().debug_assert();
        assert!(Cli::try_parse_from(["nettle", "block", "firefox", "--for", "30m"]).is_ok());
        assert!(Cli::try_parse_from(["nettle", "limit", "steam", "--off", "--up", "1M"]).is_err());
    }
}
