// SPDX-License-Identifier: GPL-3.0-or-later

//! `nettle`: the command-line interface to the `nettled` service.

mod args;
mod bridge;
mod client;
mod csv;
mod follow;
mod lock;
mod notify;
mod output;
mod protect;
mod report;
mod requests;
mod scan;
mod term;
mod text;
mod top;
mod views;

use std::io::{BufReader, ErrorKind, Write};
use std::process::ExitCode;

use args::{AutoChange, By, Cli, Command, DeviceChange, Format, PlanChange, SiteChange, Switch};
use client::ask;
use serde_json::Value;

type Render = fn(&Value) -> String;

/// How to print an answer. Only commands that list things have a CSV form.
struct Views {
    text: Render,
    csv: Render,
}

impl Views {
    fn table(text: Render, csv: Render) -> Self {
        Self { text, csv }
    }

    /// `args` refuses --csv for these.
    fn message(text: Render) -> Self {
        Self { text, csv: text }
    }
}

fn run(cli: Cli) -> Result<(), String> {
    let format = cli.format();
    let simple = |cmd: &str| ask(&requests::simple(cmd));
    let (answer, views) = match cli.command {
        Command::Status => (simple("status")?, Views::message(output::status)),
        Command::Top { by, once } => {
            if format == Format::Text && !once && term::is_interactive() {
                return top::run(by);
            }
            (top::once(by)?, Views::table(output::top, csv::top))
        }
        Command::Connections { app, limit, follow: true } => return follow::connections(app.as_deref(), limit, format),
        Command::Connections { app, limit, .. } => (
            ask(&requests::connections(app.as_deref(), limit.unwrap_or(50)))?,
            Views::table(output::connections, csv::connections),
        ),
        Command::Ports { public } => {
            let mut answer = simple("ports")?;
            if !public {
                (answer, Views::table(output::ports, csv::ports))
            } else {
                if let Some(ports) = answer["ports"].as_array_mut() {
                    ports.retain(|p| p["reach"] != "local");
                }
                (answer, Views::table(output::public_ports, csv::ports))
            }
        }
        Command::Apps => (simple("apps")?, Views::table(output::apps, csv::apps)),
        Command::Usage { app, days, by: None } => {
            (ask(&requests::usage(app.as_deref(), days))?, Views::table(output::usage, csv::usage))
        }
        Command::Usage { app, days, by: Some(By::App) } => {
            (ask(&requests::usage(app.as_deref(), days))?, Views::table(output::usage_by_app, csv::usage))
        }
        Command::Usage { app, days, by: Some(by) } => {
            let answer = ask(&requests::breakdown(by, app.as_deref(), days))?;
            if days > 30 && matches!(by, By::Host | By::Country | By::Network | By::Port) {
                eprintln!("nettle: Only the last 30 days are included. Older details are not kept.");
            }
            (answer, Views::table(output::breakdown, csv::breakdown))
        }
        Command::Alerts(a) if a.follow => return follow::alerts(a.unread, a.limit, a.notify, format),
        Command::Alerts(a) => match (a.mute, a.unmute, a.enable, a.disable) {
            _ if a.read => (ask(&requests::alerts_read())?, Views::message(output::alerts_read)),
            (Some(app), ..) => (ask(&requests::alerts_mute(&app, true))?, Views::message(output::alerts_mute)),
            (_, Some(app), ..) => (ask(&requests::alerts_mute(&app, false))?, Views::message(output::alerts_mute)),
            (_, _, Some(kind), _) => (ask(&requests::alerts_kind(kind, true))?, Views::message(output::alerts_kind)),
            (.., Some(kind)) => (ask(&requests::alerts_kind(kind, false))?, Views::message(output::alerts_kind)),
            _ => (
                ask(&requests::alerts(None, a.unread, a.limit.unwrap_or(50)))?,
                Views::table(output::alerts, csv::alerts),
            ),
        },
        Command::Plan { change: None } => (simple("plan")?, Views::message(output::plan)),
        Command::Plan { change: Some(PlanChange::Off) } => (simple("plan_off")?, Views::message(output::plan_off)),
        Command::Plan { change: Some(PlanChange::Set { limit, every, starts, used, lan }) } => {
            (ask(&requests::plan_set(limit, every, starts, used, lan))?, Views::message(output::plan_set))
        }
        Command::Devices { change: Some(DeviceChange::Rename { device, name }), .. } => {
            let name = name.unwrap_or_default();
            (ask(&requests::device_rename(&device, name.trim()))?, Views::message(output::device_renamed))
        }
        Command::Devices { change: Some(DeviceChange::Watch { switch, every }), .. } => {
            (ask(&requests::device_watch(switch == Switch::On, every))?, Views::message(output::device_watch))
        }
        Command::Devices { scan, interface, .. } => {
            let answer = if scan { scan::run(interface.as_deref())? } else { simple("devices")? };
            (answer, Views::table(output::devices, csv::devices))
        }
        Command::Block { app, direction, duration } => {
            (ask(&requests::block(&app, direction, duration))?, Views::message(output::blocked))
        }
        Command::Unblock { app } => (ask(&requests::unblock(&app))?, Views::message(output::unblocked)),
        Command::Rules => (simple("rules")?, Views::table(output::rules, csv::rules)),
        Command::Limit { app: Some(app), down, up, off, .. } => {
            (ask(&requests::limit(&app, down, up, off))?, Views::message(output::limited))
        }
        Command::Limit { app: None, down, up, off, .. } => {
            // As for an app, a direction that is not named stays as it is.
            let now = if off { Value::Null } else { simple("computer_limit")? };
            let (down, up) = (down.or(now["download_bps"].as_u64()), up.or(now["upload_bps"].as_u64()));
            (ask(&requests::computer_limit_set(down, up))?, Views::message(output::computer_limited))
        }
        Command::Limits => {
            let mut answer = simple("limits")?;
            answer["computer"] = simple("computer_limit")?;
            (answer, Views::table(output::limits, csv::limits))
        }
        Command::Auto { change: None } => (simple("auto_rules")?, Views::table(output::auto_rules, csv::auto_rules)),
        Command::Auto { change: Some(AutoChange::Add(add)) } => {
            (ask(&requests::auto_rule_save(&requests::auto_rule(add)))?, Views::message(output::auto_rule_saved))
        }
        Command::Auto { change: Some(AutoChange::On { id }) } => (switch_rule(id, true)?, Views::message(output::auto_rule_saved)),
        Command::Auto { change: Some(AutoChange::Off { id }) } => {
            (switch_rule(id, false)?, Views::message(output::auto_rule_saved))
        }
        Command::Auto { change: Some(AutoChange::Rm { id }) } => {
            (ask(&requests::auto_rule_delete(id))?, Views::message(output::auto_rule_removed))
        }
        Command::Countries { change } => {
            (protect::countries(change)?, Views::table(output::countries, csv::countries))
        }
        Command::Ask { change } => (protect::ask(change)?, Views::table(output::ask, csv::ask)),
        Command::VpnGuard { change } => (protect::vpn_guard(change)?, Views::table(output::vpn_guard, csv::vpn_guard)),
        Command::Sites { change: Some(SiteChange::Check { name }) } => {
            (ask(&requests::sites_check(&name))?, Views::message(output::site_checked))
        }
        Command::Sites { change } => (protect::sites(change)?, Views::table(output::sites, csv::sites)),
        Command::Lock { change } => {
            let (answer, show) = lock::run(change)?;
            (answer, Views::message(show))
        }
        Command::Panic => (simple("panic")?, Views::message(output::panic)),
        Command::Log { limit } => (ask(&requests::log(limit))?, Views::table(output::log, csv::log)),
        Command::Metrics => (simple("metrics")?, Views::message(output::metrics)),
        Command::Report => (report::collect(&simple("status")), Views::message(report::show)),
        Command::Bridge { read_only } => {
            let name = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
            return bridge::run(BufReader::new(std::io::stdin()), std::io::stdout(), name.trim(), read_only, ask);
        }
    };
    let text = match format {
        Format::Json => format!("{answer:#}\n"),
        Format::Csv => (views.csv)(&answer),
        Format::Text => (views.text)(&answer),
    };
    match std::io::stdout().write_all(text.as_bytes()) {
        // The reader closed early, for example `nettle apps | head`.
        Err(e) if e.kind() != ErrorKind::BrokenPipe => Err(e.to_string()),
        _ => Ok(()),
    }
}

fn switch_rule(id: i64, on: bool) -> Result<Value, String> {
    let answer = ask(&requests::simple("auto_rules"))?;
    let rule = answer["rules"].as_array().into_iter().flatten().find(|rule| rule["id"] == id);
    let mut rule = rule.cloned().ok_or_else(|| format!("There is no automatic rule {id}. List them with: nettle auto"))?;
    rule["enabled"] = on.into();
    ask(&requests::auto_rule_save(&rule))
}

fn main() -> ExitCode {
    let cli = args::parse();
    text::setup();
    match run(cli) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("nettle: {}", text::clean_lines(&error));
            if error == nettle_lock::LOCKED {
                eprintln!("Run nettle lock open, or use sudo.");
            }
            ExitCode::FAILURE
        }
    }
}
