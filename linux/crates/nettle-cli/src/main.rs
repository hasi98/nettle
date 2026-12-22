// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle`: the command-line interface to the `nettled` service.

mod output;
mod top;

use std::io::{BufRead, BufReader, ErrorKind, Write};
use std::os::unix::net::UnixStream;
use std::process::ExitCode;
use std::time::Duration;

use clap::{Parser, Subcommand, ValueEnum};
use serde_json::{json, Value};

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
#[allow(dead_code)] // Used from stage 4.
enum Direction {
    In,
    Out,
    Both,
}

#[derive(Subcommand)]
#[allow(dead_code)] // Some arguments are not used until their stage in linux/docs/PLAN.md.
enum Command {
    /// Show whether the service is running, and today's total
    Status,
    /// Live view of apps and speeds. Press q to quit
    Top,
    /// List apps and today's traffic
    Apps,
    /// Show traffic history
    Usage {
        app: Option<String>,
        /// Number of days, including today
        #[arg(long, default_value_t = 1)]
        days: u32,
    },
    /// List today's connections, with host and country
    Connections {
        app: Option<String>,
        #[arg(long, default_value_t = 50)]
        limit: usize,
    },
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

/// Sends one request to the service and returns its answer.
fn ask(request: &Value) -> Result<Value, String> {
    let path = nettle_core::paths::socket_path();
    let mut stream = UnixStream::connect(&path).map_err(|e| match e.kind() {
        ErrorKind::PermissionDenied => {
            "You are not allowed to see traffic data. Use sudo, or join the `nettle` group.".to_string()
        }
        ErrorKind::NotFound | ErrorKind::ConnectionRefused => {
            "The Nettle service is not running. Start it with: sudo systemctl start nettled".to_string()
        }
        _ => format!("Cannot reach the Nettle service: {e}"),
    })?;
    let failed = |e: std::io::Error| format!("The Nettle service did not answer: {e}");
    stream.set_read_timeout(Some(Duration::from_secs(30))).map_err(failed)?;
    writeln!(stream, "{request}").map_err(failed)?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line).map_err(failed)?;
    let mut reply: Value =
        serde_json::from_str(&line).map_err(|_| "The Nettle service sent an unreadable answer".to_string())?;
    match reply.get("error").and_then(Value::as_str) {
        Some(error) => Err(error.to_string()),
        None => Ok(reply["ok"].take()),
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let (request, table): (Value, fn(&Value) -> String) = match cli.command {
        Command::Status => (json!({ "cmd": "status" }), output::status),
        Command::Top if top::is_interactive() && !cli.json => return top::run(),
        Command::Top => (json!({ "cmd": "live" }), |v| output::live(v, usize::MAX)),
        Command::Apps => (json!({ "cmd": "apps" }), output::apps),
        Command::Usage { app, days } => (json!({ "cmd": "usage", "app": app, "days": days }), output::usage),
        Command::Connections { app, limit } => {
            (json!({ "cmd": "connections", "app": app, "limit": limit }), output::connections)
        }
        _ => return Err("This command is not available on Linux yet.".into()),
    };
    let answer = ask(&request)?;
    let text = if cli.json { format!("{answer:#}\n") } else { table(&answer) };
    match std::io::stdout().write_all(text.as_bytes()) {
        // The reader closed early, for example `nettle apps | head`.
        Err(e) if e.kind() != ErrorKind::BrokenPipe => Err(e.to_string()),
        _ => Ok(()),
    }
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nettle: {}", output::clean_lines(&error));
            ExitCode::FAILURE
        }
    }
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
