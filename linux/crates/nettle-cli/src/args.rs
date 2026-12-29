// SPDX-License-Identifier: GPL-3.0-or-later

//! The commands and options of `nettle`.

use std::ffi::OsString;

use clap::error::ErrorKind;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};

const EXAMPLES: &str = "\
Examples:
  nettle top                        Who is using the network right now
  nettle connections --follow       Print each new connection as it appears
  nettle ports --public             What can other computers reach?
  nettle usage --by host --days 7   Where the traffic of this week went
  nettle block firefox --for 30m    Block an app for half an hour
  nettle auto add block steam --days mon-fri --from 22:00 --to 07:00
  nettle apps --json | jq           Use the numbers in a script

APP is a path, a name, or part of a name. `nettle help COMMAND` shows more examples.";

#[derive(Parser)]
#[command(name = "nettle", version, about = "See and control your network traffic, per app", after_help = EXAMPLES)]
pub struct Cli {
    /// Print JSON instead of a table
    #[arg(long, global = true)]
    pub json: bool,
    /// Print a table as CSV, with exact numbers and local times
    #[arg(long, global = true)]
    pub csv: bool,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Format {
    Text,
    Json,
    Csv,
}

impl Cli {
    pub fn format(&self) -> Format {
        match (self.json, self.csv) {
            (true, _) => Format::Json,
            (_, true) => Format::Csv,
            _ => Format::Text,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Direction {
    In,
    Out,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, ValueEnum)]
pub enum View {
    App,
    Service,
    User,
    Process,
    Host,
    Country,
    Port,
    Connection,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum By {
    App,
    Hour,
    Day,
    Host,
    Country,
    Network,
    Port,
    Service,
    User,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum Kind {
    NewApp,
    NewHosts,
    Spike,
    DataPlan,
    NewDevice,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Every {
    Day,
    Week,
    Month,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Lan {
    Include,
    Exclude,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Switch {
    On,
    Off,
}

/// The first day of a data plan period, as the service counts it.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum StartDay {
    /// 1 to 31
    Month(u8),
    /// 0 is Sunday
    Week(u8),
}

/// The name of an option value, as typed on the command line and sent to the service.
pub fn name(value: impl ValueEnum) -> String {
    value.to_possible_value().map(|v| v.get_name().to_string()).unwrap_or_default()
}

#[derive(Subcommand)]
pub enum Command {
    /// Show whether the service is running, and today's total
    Status,
    /// Live view of apps and speeds. Press q to quit
    #[command(after_help = "\
Keys: a app, s service, u user, p process, h host, c connection, q quit.
Prints once if the output is not a terminal.

Examples:
  nettle top --by service           Which systemd unit or container is busy
  nettle top --by connection --once
  nettle top --by process --json")]
    Top {
        /// What to add the speeds up by
        #[arg(long, value_enum, default_value = "app")]
        by: View,
        /// Print the current speeds once, and stop
        #[arg(long)]
        once: bool,
    },
    /// List today's connections, with host and country
    #[command(after_help = "\
The arrow shows who contacted whom, and the port is written after the one that was contacted:
  curl          ->  example.com:443 (https)   curl contacted example.com
  sshd:22 (ssh) <-  203.0.113.5               203.0.113.5 contacted this computer

With --follow, a connection is printed again when it was quiet for 5 minutes.

Examples:
  nettle connections firefox
  nettle connections --follow | grep -v firefox
  nettle connections --follow --json | jq -r .remote_addr")]
    Connections {
        /// Only this app
        app: Option<String>,
        /// How many to show [default: 50]. With --follow: show this many recent ones first
        #[arg(long, value_name = "N")]
        limit: Option<usize>,
        /// Keep running and print each new connection as it appears
        #[arg(long)]
        follow: bool,
    },
    /// List programs that wait for connections
    #[command(after_help = "\
A firewall can still keep others away from a port listed here.

Examples:
  nettle ports --public
  nettle ports --csv > ports.csv")]
    Ports {
        /// Leave out ports that only this computer can reach
        #[arg(long)]
        public: bool,
    },
    /// List apps and today's traffic
    Apps,
    /// Show traffic history
    #[command(after_help = "\
Details per host, country, network and port are kept for 30 days.

Examples:
  nettle usage --days 7             Per day and per app
  nettle usage --by hour            Today, hour by hour
  nettle usage firefox --by host    Where one app sends its traffic
  nettle usage --by day --days 30 --csv > month.csv")]
    Usage {
        /// Only this app
        app: Option<String>,
        /// Number of days, including today
        #[arg(long, default_value_t = 1)]
        days: u32,
        /// What to add the traffic up by
        #[arg(long, value_enum)]
        by: Option<By>,
    },
    /// Show recent alerts, or change which ones you get
    #[command(after_help = "\
Kinds of alerts: new-app, new-hosts, spike, data-plan, new-device.

Examples:
  nettle alerts --unread
  nettle alerts --follow --notify   Desktop notifications, for example from autostart
  nettle alerts --mute steam
  nettle alerts --disable spike")]
    Alerts(Alerts),
    /// Show data plan usage, or change the plan
    #[command(after_help = "\
Examples:
  nettle plan set 100G              100 GB per month
  nettle plan set 20G --every week --starts mon
  nettle plan set --used 34.5G      Correct it to what your provider says
  nettle plan off")]
    Plan {
        #[command(subcommand)]
        change: Option<PlanChange>,
    },
    /// List devices on the local network
    #[command(after_help = "\
DEVICE is an address, a MAC address, or a name.

Examples:
  nettle devices --scan
  nettle devices rename 192.168.1.20 \"Living room TV\"
  nettle devices watch on --every 10m")]
    Devices {
        /// Scan now instead of showing the last results
        #[arg(long)]
        scan: bool,
        /// Network interface to scan, for example eth0
        #[arg(long, value_name = "NAME", requires = "scan")]
        interface: Option<String>,
        #[command(subcommand)]
        change: Option<DeviceChange>,
    },
    /// Block an app's network access
    #[command(after_help = "\
Examples:
  nettle block firefox --for 30m
  nettle block /usr/bin/python3.12 --direction in")]
    Block {
        app: String,
        /// Block connections from others, to others, or both
        #[arg(long, value_enum, default_value = "both")]
        direction: Direction,
        /// Unblock automatically, for example 30m or 2h
        #[arg(long = "for", value_name = "TIME", value_parser = seconds)]
        duration: Option<i64>,
    },
    /// Remove an app's block
    Unblock { app: String },
    /// List firewall rules
    Rules,
    /// Limit the speed of an app or of the whole computer, for example --down 512K or --up 1.5M (bytes per second)
    #[command(after_help = "\
With --computer, all apps share the limit. Traffic in the local network is not slowed, and neither
is SSH, so that a server stays reachable.

Examples:
  nettle limit steam --down 2M
  nettle limit steam --off
  nettle limit --computer --down 2M --up 500K")]
    Limit {
        #[arg(required_unless_present = "computer", conflicts_with = "computer")]
        app: Option<String>,
        /// The whole computer instead of one app
        #[arg(long)]
        computer: bool,
        /// Fastest download, for example 512K
        #[arg(long, value_name = "SPEED", value_parser = bytes)]
        down: Option<u64>,
        /// Fastest upload
        #[arg(long, value_name = "SPEED", value_parser = bytes)]
        up: Option<u64>,
        /// Remove the limit
        #[arg(long, conflicts_with_all = ["down", "up"])]
        off: bool,
    },
    /// List speed limits
    Limits,
    /// List automatic rules, or change them: blocks and limits by time or by amount of data
    #[command(after_help = "\
A rule works together with the blocks and limits you set by hand: the strictest one applies.

Examples:
  nettle auto
  nettle auto add block steam --days mon-fri --from 22:00 --to 07:00
  nettle auto add limit firefox --down 500K --after 5G --per month
  nettle auto off 2")]
    Auto {
        #[command(subcommand)]
        change: Option<AutoChange>,
    },
    /// Show blocked countries, or change them
    #[command(after_help = "\
CODE has two letters, for example DE. Blocking counts in both directions and for all apps, except the
ones you name. Addresses whose country is unknown, the local network and SSH to this computer
always work.

Examples:
  nettle countries block CN RU
  nettle countries except firefox
  nettle countries off              Keeps the list for: nettle countries on")]
    Countries {
        #[command(subcommand)]
        change: Option<CountryChange>,
    },
    /// Ask before a new program can use the internet
    #[command(after_help = "\
Everything that used the network before goes on working. A program that is new is refused until you
allow it. If it does not connect by itself after that, try again in the program.

Examples:
  sudo nettle ask on
  nettle ask                        Which programs wait for an answer
  nettle ask allow curl --until-restart
  nettle ask forget curl            Ask again the next time")]
    Ask {
        #[command(subcommand)]
        change: Option<AskChange>,
    },
    /// Internet only through the VPN: when it drops, programs are blocked
    #[command(after_help = "\
While the VPN is down, only its own programs, the local network and SSH to this computer work.
Without a change, this lists the network interfaces.

Examples:
  nettle vpn-guard on --adapter wg0
  nettle vpn-guard on --adapter tun0 --program /usr/sbin/openvpn --no-lan
  nettle vpn-guard off")]
    VpnGuard {
        #[command(subcommand)]
        change: Option<GuardChange>,
    },
    /// Block websites, ads and trackers
    #[command(after_help = "\
A name includes everything below it: youtube.com also blocks m.youtube.com. Programs that use
encrypted DNS of their own, and containers, are not covered.
Block lists: ads, ads-strict, malware, adguard. They are downloaded only while they are on.

Examples:
  nettle sites block youtube.com
  nettle sites allow example.com    Works also when a block list has it
  nettle sites list on ads
  nettle sites check example.com    Is it blocked, and why?
  nettle sites off                  Keeps everything for: nettle sites on
  nettle auto add block --site youtube.com --days mon-fri --from 09:00 --to 17:00")]
    Sites {
        #[command(subcommand)]
        change: Option<SiteChange>,
    },
    /// Remove every block and speed limit, and turn off automatic rules, blocked countries and websites, asking and
    /// the VPN guard
    Panic,
    /// Show the lock, or let only people with permission change anything
    #[command(after_help = "\
With the lock on, members of the group nettle can still look at everything. Changes need the
passcode or sudo. Opening it lasts 10 minutes, for everyone in the group.

Examples:
  sudo nettle lock on --passcode    Asks for a passcode, which opens the lock
  sudo nettle lock on               Only sudo opens it
  nettle lock open                  Allow changes for 10 minutes
  sudo nettle lock off              Also when the passcode is forgotten

In a script, a passcode is read from standard input, one per line. It is never an option.")]
    Lock {
        #[command(subcommand)]
        change: Option<LockChange>,
    },
    /// Show what changed blocks, limits and the lock, newest first
    Log {
        /// How many to show
        #[arg(long, value_name = "N", default_value_t = 50)]
        limit: usize,
    },
    /// Print counters in the Prometheus text format
    #[command(after_help = "\
To let Prometheus fetch them, set \"metrics_listen\": \"127.0.0.1:9477\" in /etc/nettle/config.json.
For the textfile collector of node_exporter:
  nettle metrics > nettle.prom.new && mv nettle.prom.new nettle.prom")]
    Metrics,
    /// Print versions and settings to paste into a bug report
    #[command(after_help = "It holds no app names, paths, addresses, host names or user names.")]
    Report,
    /// Used by the Nettle app on another computer, through SSH
    Bridge {
        /// Refuse every change
        #[arg(long)]
        read_only: bool,
    },
}

#[derive(Subcommand)]
pub enum CountryChange {
    /// Block these countries too
    Block {
        #[arg(value_name = "CODE", required = true, value_parser = country)]
        codes: Vec<String>,
    },
    /// Take these countries off the list
    Unblock {
        #[arg(value_name = "CODE", required = true, value_parser = country)]
        codes: Vec<String>,
    },
    /// Let an app reach blocked countries
    Except {
        app: String,
        /// Block them for this app again
        #[arg(long)]
        remove: bool,
    },
    /// Block the countries on the list
    On,
    /// Block no country, and keep the list
    Off,
}

#[derive(Subcommand)]
pub enum AskChange {
    /// Refuse new programs until you allow them
    On,
    /// Let every program connect. Keeps your answers
    Off,
    /// Let an app connect
    Allow {
        app: String,
        /// Only until this computer restarts
        #[arg(long)]
        until_restart: bool,
    },
    /// Do not let an app connect
    Block {
        app: String,
        /// Only until this computer restarts
        #[arg(long)]
        until_restart: bool,
    },
    /// Remove the answer about an app, so that it is asked about again
    Forget { app: String },
}

#[derive(Subcommand)]
pub enum GuardChange {
    /// Allow the internet only through the VPN
    On {
        /// Network interface of the VPN, for example wg0 [default: the one from before]
        #[arg(long, value_name = "NAME")]
        adapter: Option<String>,
        /// Program of the VPN, which may use any interface. Can be repeated [default: found by itself]
        #[arg(long = "program", value_name = "APP")]
        programs: Vec<String>,
        /// Block the local network too
        #[arg(long)]
        no_lan: bool,
    },
    /// Allow the internet on every interface
    Off,
}

#[derive(Subcommand)]
pub enum SiteChange {
    /// Block these websites too
    Block {
        #[arg(value_name = "NAME", required = true)]
        names: Vec<String>,
    },
    /// Never block these websites because of a block list or a larger block
    Allow {
        #[arg(value_name = "NAME", required = true)]
        names: Vec<String>,
    },
    /// Take websites off your own lists
    Remove {
        #[arg(value_name = "NAME", required = true)]
        names: Vec<String>,
    },
    /// Turn a block list on or off, for example: nettle sites list on ads
    List {
        #[arg(value_enum)]
        switch: Switch,
        id: String,
    },
    /// Show whether a website is blocked, and why
    Check { name: String },
    /// Block what is on the lists
    On,
    /// Block no website, and keep the lists
    Off,
    /// Stop browsers from switching to encrypted DNS by themselves
    EncryptedDns {
        #[arg(value_enum)]
        switch: Switch,
    },
}

#[derive(Args)]
pub struct Alerts {
    /// Only alerts that are not marked as read
    #[arg(long)]
    pub unread: bool,
    /// How many to show [default: 50]. With --follow: show this many recent ones first
    #[arg(long, value_name = "N")]
    pub limit: Option<usize>,
    /// Keep running and print new alerts as they arrive
    #[arg(long)]
    pub follow: bool,
    /// Show important ones as desktop notifications instead (needs notify-send)
    #[arg(long, requires = "follow")]
    pub notify: bool,
    /// Mark all as read
    #[arg(long, group = "change")]
    pub read: bool,
    /// No more alerts about this app
    #[arg(long, value_name = "APP", group = "change")]
    pub mute: Option<String>,
    /// Alerts about this app again
    #[arg(long, value_name = "APP", group = "change")]
    pub unmute: Option<String>,
    /// Turn a kind of alert on
    #[arg(long, value_name = "KIND", value_enum, group = "change")]
    pub enable: Option<Kind>,
    /// Turn a kind of alert off
    #[arg(long, value_name = "KIND", value_enum, group = "change")]
    pub disable: Option<Kind>,
}

impl Alerts {
    fn is_change(&self) -> bool {
        self.read || self.mute.is_some() || self.unmute.is_some() || self.enable.is_some() || self.disable.is_some()
    }
}

#[derive(Subcommand)]
pub enum PlanChange {
    /// Set or change the data plan. What you leave out stays as it is
    #[command(arg_required_else_help = true, after_help = "\
Sizes are decimal, as providers count them: 500M, 100G, 1.5T.

Examples:
  nettle plan set 100G --starts 15        Every month from the 15th
  nettle plan set 20G --every week --starts mon
  nettle plan set --used 34.5G")]
    Set {
        /// Traffic allowed per period, for example 100G
        #[arg(value_parser = limit_size)]
        limit: Option<u64>,
        /// How long a period is
        #[arg(long, value_enum)]
        every: Option<Every>,
        /// First day of the period: 1 to 31, or mon to sun
        #[arg(long, value_name = "DAY", value_parser = start_day)]
        starts: Option<StartDay>,
        /// What your provider says you used in this period so far
        #[arg(long, value_name = "SIZE", value_parser = decimal_size)]
        used: Option<u64>,
        /// Whether traffic in the local network counts
        #[arg(long, value_enum)]
        lan: Option<Lan>,
    },
    /// Stop using a data plan
    Off,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
pub enum Action {
    Block,
    Limit,
}

/// 1 is Monday, 7 is Sunday.
#[derive(Clone, Debug, PartialEq)]
pub struct Days(pub Vec<u8>);

#[derive(Subcommand)]
pub enum AutoChange {
    /// Add a rule
    #[command(after_help = "\
A rule needs a time (--days, --from and --to) or an amount of data (--after and --per).
Times are local. If --to is earlier than --from, it ends on the next day.
The amount is download and upload together, without the local network.

Examples:
  nettle auto add block steam discord --days mon-fri --from 22:00 --to 07:00 --name Night
  nettle auto add limit --computer --down 1M --from 09:00 --to 17:00
  nettle auto add block firefox --after 2G --per day
  nettle auto add block --site youtube.com --site reddit.com --days mon-fri --from 09:00 --to 17:00
  nettle auto add limit --computer --down 500K --after 100G --per month --reset-day 15")]
    Add(AutoAdd),
    /// Turn a rule on
    On { id: i64 },
    /// Turn a rule off and keep it
    Off { id: i64 },
    /// Remove a rule
    Rm { id: i64 },
}

#[derive(Args)]
pub struct AutoAdd {
    #[arg(value_enum)]
    pub action: Action,
    #[arg(value_name = "APP", required_unless_present_any = ["computer", "sites"], conflicts_with_all = ["computer", "sites"])]
    pub apps: Vec<String>,
    /// The whole computer instead of apps. It can only be limited
    #[arg(long)]
    pub computer: bool,
    /// A website instead of apps. It can only be blocked, and at certain times. Can be repeated
    #[arg(long = "site", value_name = "NAME", conflicts_with = "computer")]
    pub sites: Vec<String>,
    /// Fastest download, for example 512K (bytes per second)
    #[arg(long, value_name = "SPEED", value_parser = bytes)]
    pub down: Option<u64>,
    /// Fastest upload
    #[arg(long, value_name = "SPEED", value_parser = bytes)]
    pub up: Option<u64>,
    /// Days on which it starts, for example mon-fri or sat,sun [default: every day]
    #[arg(long, value_parser = days, conflicts_with = "after")]
    pub days: Option<Days>,
    /// When it starts, for example 22:00
    #[arg(long, value_name = "TIME", value_parser = time_of_day, requires = "to", conflicts_with = "after")]
    pub from: Option<String>,
    /// When it ends
    #[arg(long, value_name = "TIME", value_parser = time_of_day, requires = "from", conflicts_with = "after")]
    pub to: Option<String>,
    /// Start when this much data is used, for example 5G
    #[arg(long, value_name = "SIZE", value_parser = amount, requires = "per")]
    pub after: Option<u64>,
    /// Count the data per day, week or month
    #[arg(long, value_enum, requires = "after")]
    pub per: Option<Every>,
    /// First day of the period: 1 to 31, or mon to sun [default: 1 or mon]
    #[arg(long, value_name = "DAY", value_parser = start_day, requires = "after")]
    pub reset_day: Option<StartDay>,
    /// A name for the rule
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Subcommand)]
pub enum DeviceChange {
    /// Give a device a name. Without NAME, the name is removed
    Rename { device: String, name: Option<String> },
    /// Scan the network again and again, for alerts about new devices
    Watch {
        #[arg(value_enum)]
        switch: Switch,
        /// Time between scans, for example 10m or 1h
        #[arg(long, value_name = "TIME", value_parser = minutes)]
        every: Option<u32>,
    },
}

#[derive(Subcommand)]
pub enum LockChange {
    /// Turn the lock on. Needs sudo
    #[command(after_help = "--grant, --owner and --owner-name are only for the Nettle app.")]
    On {
        /// Ask for a passcode that opens the lock. Without it, only sudo does
        #[arg(long, conflicts_with_all = ["owner", "grant"])]
        passcode: bool,
        /// For the Nettle app: anyone in the group nettle can choose the passcode, once, for 2 minutes
        #[arg(long, conflicts_with = "owner")]
        grant: bool,
        /// For the Nettle app: the key of the PC that manages this one
        #[arg(long, value_name = "ID", requires = "owner_name", value_parser = owner_id)]
        owner: Option<String>,
        /// For the Nettle app: the name of that PC
        #[arg(long, value_name = "NAME", requires = "owner", value_parser = owner_name)]
        owner_name: Option<String>,
    },
    /// Remove the lock, with the passcode or sudo
    Off,
    /// Allow changes for 10 minutes, with the passcode or sudo
    Open,
    /// Close the lock again before the 10 minutes are over
    Close,
    /// Change the passcode, with the old one or sudo
    Passcode {
        /// Remove the passcode, so that only sudo opens the lock
        #[arg(long)]
        remove: bool,
    },
    /// For the Nettle app: allow a new passcode without the old one, for 2 minutes. Needs sudo
    Grant,
}

fn owner_id(text: &str) -> Result<String, String> {
    let id = nettle_lock::from_hex::<32>(text).ok_or("this must be 64 hexadecimal digits")?;
    Ok(nettle_lock::to_hex(&id))
}

fn owner_name(text: &str) -> Result<String, String> {
    if nettle_lock::is_owner_name(text) {
        Ok(text.into())
    } else {
        Err(format!("use one line of at most {} ordinary characters", nettle_lock::MAX_NAME))
    }
}

/// The service knows which codes exist.
fn country(text: &str) -> Result<String, String> {
    if text.len() == 2 && text.bytes().all(|b| b.is_ascii_alphabetic()) {
        Ok(text.to_ascii_uppercase())
    } else {
        Err("use a code of two letters, for example DE".into())
    }
}

/// Reads times such as 90s, 30m, 2h or 1d.
fn seconds(text: &str) -> Result<i64, String> {
    let units = [('s', 1), ('m', 60), ('h', 3600), ('d', 86_400)];
    units
        .iter()
        .find_map(|(unit, size)| text.strip_suffix(*unit)?.parse::<u32>().ok().map(|n| i64::from(n) * size))
        .ok_or_else(|| "use a number and s, m, h or d, for example 30m".into())
}

fn minutes(text: &str) -> Result<u32, String> {
    match seconds(text)? {
        n if n >= 60 && n % 60 == 0 => u32::try_from(n / 60).map_err(|_| "this is too long".into()),
        _ => Err("use whole minutes, for example 10m".into()),
    }
}

/// Reads speeds such as 512K, 1.5M or 1G, in bytes per second.
fn bytes(text: &str) -> Result<u64, String> {
    let units = [('K', 1024.0), ('M', 1024.0 * 1024.0), ('G', 1024.0 * 1024.0 * 1024.0)];
    with_unit(text, &units)
        .filter(|n| *n >= 1.0)
        .map(|n| n as u64)
        .ok_or_else(|| "use a number and K, M or G, for example 512K or 1.5M (bytes per second)".into())
}

/// Reads sizes such as 500M, 100G or 1.5T, the way providers count them.
fn decimal_size(text: &str) -> Result<u64, String> {
    let upper = text.to_ascii_uppercase();
    if upper == "0" {
        return Ok(0);
    }
    with_unit(upper.strip_suffix('B').unwrap_or(&upper), &[('K', 1e3), ('M', 1e6), ('G', 1e9), ('T', 1e12)])
        // The service keeps sizes as signed 64-bit numbers.
        .filter(|n| (0.0..9e18).contains(n))
        .map(|n| n.round() as u64)
        .ok_or_else(|| "use a number and M, G or T, for example 100G".into())
}

fn limit_size(text: &str) -> Result<u64, String> {
    match decimal_size(text)? {
        0 => Err("this must be more than 0. To stop using a data plan: nettle plan off".into()),
        size => Ok(size),
    }
}

fn amount(text: &str) -> Result<u64, String> {
    decimal_size(text).and_then(|size| if size == 0 { Err("this must be more than 0".into()) } else { Ok(size) })
}

/// Reads times such as 7:00 or 22:30.
fn time_of_day(text: &str) -> Result<String, String> {
    let number = |part: &str, below: u32| {
        let digits = (1..=2).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
        part.parse::<u32>().ok().filter(|n| digits && *n < below)
    };
    text.split_once(':')
        .filter(|(_, minute)| minute.len() == 2)
        .and_then(|(hour, minute)| Some(format!("{:02}:{:02}", number(hour, 24)?, number(minute, 60)?)))
        .ok_or_else(|| "use hours and minutes from 00:00 to 23:59, for example 22:00".into())
}

/// Reads days such as mon-fri or sat,sun.
fn days(text: &str) -> Result<Days, String> {
    let day = |text: &str| match start_day(text.trim()) {
        // Weeks begin on Monday here.
        Ok(StartDay::Week(day)) => Ok(if day == 0 { 7 } else { day }),
        _ => Err("use mon, tue, wed, thu, fri, sat and sun, for example mon-fri or sat,sun"),
    };
    let mut found = [false; 7];
    for part in text.split(',') {
        let (first, last) = part.split_once('-').unwrap_or((part, part));
        let (mut now, last) = (day(first)?, day(last)?);
        found[usize::from(now) - 1] = true;
        while now != last {
            now = now % 7 + 1;
            found[usize::from(now) - 1] = true;
        }
    }
    Ok(Days((1..=7).filter(|day| found[usize::from(*day) - 1]).collect()))
}

fn with_unit(text: &str, units: &[(char, f64)]) -> Option<f64> {
    let upper = text.to_ascii_uppercase();
    units
        .iter()
        .find_map(|(unit, size)| upper.strip_suffix(*unit)?.parse::<f64>().ok().map(|n| n * size))
        .filter(|n| n.is_finite())
}

fn start_day(text: &str) -> Result<StartDay, String> {
    let lower = text.to_ascii_lowercase();
    let week = ["sunday", "monday", "tuesday", "wednesday", "thursday", "friday", "saturday"];
    if lower.len() >= 3 {
        if let Some(day) = week.iter().position(|name| name.starts_with(&lower)) {
            return Ok(StartDay::Week(day as u8));
        }
    }
    match lower.parse() {
        Ok(day @ 1..=31) => Ok(StartDay::Month(day)),
        _ => Err("use 1 to 31, or mon, tue, wed, thu, fri, sat or sun".into()),
    }
}

/// Reads the command line. Prints help or an error and ends the program if there is nothing to do.
pub fn parse() -> Cli {
    parse_from(std::env::args_os()).unwrap_or_else(|e| e.exit())
}

pub fn parse_from<T: Into<OsString> + Clone>(args: impl IntoIterator<Item = T>) -> Result<Cli, clap::Error> {
    let cli = Cli::try_parse_from(args)?;
    match problem(&cli) {
        Some(text) => Err(Cli::command().error(ErrorKind::ArgumentConflict, text)),
        None => Ok(cli),
    }
}

/// What the definitions above cannot express.
fn problem(cli: &Cli) -> Option<&'static str> {
    if cli.json && cli.csv {
        return Some("--json cannot be used with --csv");
    }
    match &cli.command {
        Command::Usage { app: Some(_), by: Some(By::Service | By::User), .. } => {
            return Some("--by service and --by user show all apps together, so they cannot be used with an app");
        }
        Command::Alerts(a) if a.is_change() && (a.unread || a.limit.is_some() || a.follow) => {
            return Some("change alerts and list them with two separate commands");
        }
        Command::Alerts(a) if a.notify && (cli.json || cli.csv) => {
            return Some("--notify prints nothing, so it cannot be used with --json or --csv");
        }
        Command::Devices { scan: true, change: Some(_), .. } => {
            return Some("--scan cannot be used with rename or watch");
        }
        Command::Devices { change: Some(DeviceChange::Watch { switch: Switch::Off, every: Some(_) }), .. } => {
            return Some("--every is only for: nettle devices watch on");
        }
        Command::Limit { computer: true, down: None, up: None, off: false, .. } => {
            return Some("give a speed with --down or --up, or use --off");
        }
        Command::Auto { change: Some(AutoChange::Add(rule)) } => {
            if let Some(problem) = auto_problem(rule) {
                return Some(problem);
            }
        }
        Command::Plan { change: Some(PlanChange::Set { every, starts: Some(starts), .. }) } => match (every, starts) {
            (Some(Every::Day), _) => return Some("a daily plan starts at midnight, so leave out --starts"),
            (Some(Every::Week), StartDay::Month(_)) => {
                return Some("a weekly plan starts on a day such as --starts mon");
            }
            (Some(Every::Month), StartDay::Week(_)) => {
                return Some("a monthly plan starts on a day from 1 to 31, such as --starts 15");
            }
            _ => {}
        },
        _ => {}
    }
    (cli.csv && !has_table(&cli.command)).then_some("this command has no table to print as CSV. Try --json")
}

fn auto_problem(rule: &AutoAdd) -> Option<&'static str> {
    let has_speed = rule.down.or(rule.up).is_some();
    match (rule.per, rule.reset_day) {
        _ if rule.computer && rule.action == Action::Block => Some("the whole computer can only be limited, not blocked"),
        _ if !rule.sites.is_empty() && rule.action == Action::Limit => Some("websites can only be blocked, not limited"),
        _ if !rule.sites.is_empty() && rule.after.is_some() => {
            Some("websites can only be blocked at certain times, with --days, --from and --to")
        }
        _ if rule.action == Action::Block && has_speed => Some("--down and --up are only for: nettle auto add limit"),
        _ if rule.action == Action::Limit && !has_speed => Some("give a speed with --down or --up"),
        _ if rule.after.is_none() && rule.days.is_none() && rule.from.is_none() => {
            Some("say when: --from and --to, --days, or --after and --per")
        }
        (Some(Every::Day), Some(_)) => Some("a day starts at midnight, so leave out --reset-day"),
        (Some(Every::Week), Some(StartDay::Month(_))) => Some("a week starts on a day such as --reset-day mon"),
        (Some(Every::Month), Some(StartDay::Week(_))) => {
            Some("a month starts on a day from 1 to 31, such as --reset-day 15")
        }
        _ => None,
    }
}

fn has_table(command: &Command) -> bool {
    match command {
        Command::Alerts(alerts) => !alerts.is_change(),
        Command::Devices { change, .. } => change.is_none(),
        Command::Auto { change } => change.is_none(),
        Command::Countries { change } => change.is_none(),
        Command::Ask { change } => change.is_none(),
        Command::VpnGuard { change } => change.is_none(),
        Command::Sites { change } => change.is_none(),
        Command::Top { .. }
        | Command::Connections { .. }
        | Command::Ports { .. }
        | Command::Apps
        | Command::Usage { .. }
        | Command::Rules
        | Command::Limits
        | Command::Log { .. } => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parses(line: &str) -> bool {
        parse_from(line.split(' ')).is_ok()
    }

    #[test]
    fn reads_times_and_speeds() {
        assert_eq!(seconds("90s"), Ok(90));
        assert_eq!(seconds("2h"), Ok(7200));
        assert!(seconds("30").is_err() && seconds("-1m").is_err() && seconds("1é").is_err());
        assert_eq!((minutes("10m"), minutes("1h"), minutes("120s")), (Ok(10), Ok(60), Ok(2)));
        assert!(minutes("30s").is_err() && minutes("90s").is_err() && minutes("0m").is_err());
        assert_eq!(bytes("512K"), Ok(512 * 1024));
        assert_eq!(bytes("1.5m"), Ok(1536 * 1024));
        assert!(bytes("5").is_err() && bytes("-1M").is_err() && bytes("NaNM").is_err());
    }

    #[test]
    fn reads_sizes_the_way_providers_count() {
        assert_eq!(decimal_size("100G"), Ok(100_000_000_000));
        assert_eq!(decimal_size("1.5tb"), Ok(1_500_000_000_000));
        assert_eq!((decimal_size("500M"), decimal_size("0")), (Ok(500_000_000), Ok(0)));
        for wrong in ["", "5", "G", "-1G", "NaNG", "infG", "1e30T", "1 G é"] {
            assert!(decimal_size(wrong).is_err(), "{wrong}");
        }
        assert!(limit_size("0").is_err() && limit_size("0G").is_err());
    }

    #[test]
    fn reads_the_first_day_of_a_plan() {
        assert_eq!((start_day("sun"), start_day("Mon"), start_day("saturday")), (
            Ok(StartDay::Week(0)),
            Ok(StartDay::Week(1)),
            Ok(StartDay::Week(6)),
        ));
        assert_eq!((start_day("1"), start_day("31")), (Ok(StartDay::Month(1)), Ok(StartDay::Month(31))));
        for wrong in ["0", "32", "s", "mo", "", "monkey", "-1"] {
            assert!(start_day(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn reads_days_and_times_of_day() {
        for (text, expected) in [
            ("mon-fri", &[1, 2, 3, 4, 5][..]), ("sat,Sun", &[6, 7]), ("fri-mon", &[1, 5, 6, 7]), ("wed", &[3]),
            ("mon-sun", &[1, 2, 3, 4, 5, 6, 7]), ("tue,mon-wed", &[1, 2, 3]),
        ] {
            assert_eq!(days(text), Ok(Days(expected.into())), "{text}");
        }
        for wrong in ["", "mon-", "mon,", "1", "mon-fri-sun", "daily"] {
            assert!(days(wrong).is_err(), "{wrong}");
        }
        assert_eq!((time_of_day("7:05"), time_of_day("23:59")), (Ok("07:05".into()), Ok("23:59".into())));
        for wrong in ["24:00", "7", "7:5", "12:60", "+1:00", "1:000", ":00", "é:00"] {
            assert!(time_of_day(wrong).is_err(), "{wrong}");
        }
    }

    #[test]
    fn command_definitions_are_valid() {
        Cli::command().debug_assert();
        for right in [
            "nettle block firefox --for 30m",
            "nettle --json top",
            "nettle top --by connection --once --csv",
            "nettle connections firefox --limit 5 --follow --json",
            "nettle usage firefox --by host --days 30",
            "nettle alerts --follow --notify",
            "nettle alerts --disable new-hosts",
            "nettle plan",
            "nettle plan set 100G --every month --starts 15 --used 0 --lan exclude",
            "nettle plan set --starts mon",
            "nettle devices --scan --interface eth0",
            "nettle devices --json rename tv",
            "nettle devices watch on --every 10m",
            "nettle log --limit 5 --csv",
            "nettle limit steam --down 1M",
            "nettle limit --computer --down 2M --up 500K",
            "nettle limit --computer --off",
            "nettle auto --csv",
            "nettle auto add block steam firefox --days mon-fri --from 22:00 --to 07:00 --name Night",
            "nettle auto add block steam --days sat,sun",
            "nettle auto add limit firefox --down 500K --after 5G --per month --reset-day 1",
            "nettle auto add limit --computer --up 500K --after 5G --per week --reset-day mon",
            "nettle auto off 3",
            "nettle countries --csv",
            "nettle countries block cn RU",
            "nettle countries except firefox --remove",
            "nettle countries off --json",
            "nettle ask on",
            "nettle ask allow curl --until-restart",
            "nettle ask forget curl",
            "nettle vpn-guard on",
            "nettle vpn-guard on --adapter wg0 --program openvpn --program /opt/vpn --no-lan",
            "nettle sites --csv",
            "nettle sites block youtube.com reddit.com",
            "nettle sites list on ads --json",
            "nettle sites encrypted-dns off",
            "nettle auto add block --site youtube.com --site a.com --days mon-fri --from 9:00 --to 17:00",
            "nettle lock --json",
            "nettle lock on --passcode",
            "nettle lock on --grant",
            "nettle lock passcode --remove",
        ] {
            assert!(parses(right), "{right}");
        }
        for wrong in [
            "nettle limit steam --off --up 1M",
            "nettle --json top --csv",
            "nettle status --csv",
            "nettle plan --csv",
            "nettle usage firefox --by user",
            "nettle alerts --notify",
            "nettle alerts --read --mute steam",
            "nettle alerts --read --follow",
            "nettle alerts --enable everything",
            "nettle plan set",
            "nettle plan set 0G",
            "nettle plan set --every week --starts 3",
            "nettle plan set --every month --starts mon",
            "nettle plan set --every day --starts 3",
            "nettle devices --interface eth0",
            "nettle devices --scan rename tv",
            "nettle devices watch off --every 10m",
            "nettle limit",
            "nettle limit --computer",
            "nettle limit steam --computer --down 1M",
            "nettle auto add block",
            "nettle auto add block steam",
            "nettle auto add block steam --computer --days mon",
            "nettle auto add block --computer --days mon",
            "nettle auto add block steam --days mon --down 1M",
            "nettle auto add limit steam --days mon",
            "nettle auto add block steam --from 22:00",
            "nettle auto add block steam --after 5G",
            "nettle auto add block steam --after 0G --per day",
            "nettle auto add block steam --after 5G --per day --days mon",
            "nettle auto add block steam --after 5G --per day --reset-day 1",
            "nettle auto add block steam --after 5G --per week --reset-day 1",
            "nettle auto add block steam --after 5G --per month --reset-day mon",
            "nettle auto rm",
            "nettle countries block",
            "nettle countries block CHN",
            "nettle countries block CN --csv",
            "nettle ask curl",
            "nettle ask allow",
            "nettle ask forget curl --until-restart",
            "nettle vpn-guard on wg0",
            "nettle vpn-guard off --no-lan",
            "nettle sites block",
            "nettle sites list ads",
            "nettle sites check a.com --csv",
            "nettle auto add block steam --site youtube.com --days mon",
            "nettle auto add block --computer --site youtube.com --days mon",
            "nettle auto add limit --site youtube.com --down 1M --days mon",
            "nettle auto add block --site youtube.com --after 5G --per day",
            "nettle auto add block --site youtube.com",
            "nettle auto rm 1 --csv",
            "nettle lock --csv",
            "nettle lock on secret1",
            "nettle lock open secret1",
            "nettle lock on --passcode secret1",
            "nettle lock on --owner-name PC",
            "nettle lock on --grant --passcode",
        ] {
            assert!(!parses(wrong), "{wrong}");
        }
    }

    #[test]
    fn the_app_names_the_pc_that_manages_the_lock() {
        let key = "AB".repeat(32);
        let on = |args: &[&str]| parse_from(["nettle", "lock", "on"].iter().chain(args)).map(|cli| cli.command);
        let Ok(Command::Lock { change: Some(LockChange::On { owner, owner_name, .. }) }) =
            on(&["--owner", &key, "--owner-name", "Büro PC (2)"])
        else {
            panic!("not accepted")
        };
        assert_eq!((owner, owner_name.as_deref()), (Some("ab".repeat(32)), Some("Büro PC (2)")));
        for wrong in [
            &["--owner", &key][..],
            &["--owner", "ab", "--owner-name", "PC"],
            &["--owner", &key, "--owner-name", "a\nb"],
            &["--owner", &key, "--owner-name", ""],
            &["--owner", &key, "--owner-name=--json"],
            &["--owner", &key, "--owner-name", "PC", "--passcode"],
            &["--owner", &key, "--owner-name", "PC", "--grant"],
        ] {
            assert!(on(wrong).is_err(), "{wrong:?}");
        }
    }

    #[test]
    fn mistakes_end_with_status_2() {
        for wrong in ["nettle status --csv", "nettle apps --json --csv", "nettle plan set", "nettle nonsense"] {
            assert_eq!(parse_from(wrong.split(' ')).err().map(|e| e.exit_code()), Some(2), "{wrong}");
        }
    }
}
