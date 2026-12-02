// SPDX-License-Identifier: GPL-3.0-or-later

//! Nettle Layer 0 ETW Spike (`nettle-spike`)
//!
//! Proves per-process network byte accounting on Windows using the
//! `Microsoft-Windows-Kernel-Network` ETW provider.
//!
//! Provider metadata (verified via `wevtutil gp Microsoft-Windows-Kernel-Network /ge:true /gm:true`):
//! - Provider Name: `Microsoft-Windows-Kernel-Network`
//! - Provider GUID: `{7DD42A49-5329-4832-8DFD-43D979153A88}`
//! - Keywords:
//!   - `0x0000000000000010` (`KERNEL_NETWORK_KEYWORD_IPV4`)
//!   - `0x0000000000000020` (`KERNEL_NETWORK_KEYWORD_IPV6`)
//! - Level: `4` (`win:Informational`)
//! - Event IDs for TCP/UDP Send & Receive (IPv4 & IPv6):
//!   - `10`: TCPv4 Data sent     (Task 10 `KERNEL_NETWORK_TASK_TCPIP`, Opcode 10)
//!   - `11`: TCPv4 Data received (Task 10 `KERNEL_NETWORK_TASK_TCPIP`, Opcode 11)
//!   - `26`: TCPv6 Data sent     (Task 10 `KERNEL_NETWORK_TASK_TCPIP`, Opcode 10)
//!   - `27`: TCPv6 Data received (Task 10 `KERNEL_NETWORK_TASK_TCPIP`, Opcode 11)
//!   - `42`: UDPv4 Data sent     (Task 11 `KERNEL_NETWORK_TASK_UDPIP`, Opcode 42)
//!   - `43`: UDPv4 Data received (Task 11 `KERNEL_NETWORK_TASK_UDPIP`, Opcode 43)
//!   - `58`: UDPv6 Data sent     (Task 11 `KERNEL_NETWORK_TASK_UDPIP`, Opcode 42)
//!   - `59`: UDPv6 Data received (Task 11 `KERNEL_NETWORK_TASK_UDPIP`, Opcode 43)

mod aggregator;
mod process;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, TraceError, UserTrace};
use ferrisetw::EventRecord;

use aggregator::{bytes_to_kbps, bytes_to_mb, Direction, NetworkEvent, TrafficAggregator};
use process::ProcessResolver;

const SESSION_NAME: &str = "NettleEtwSpikeSession";
const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const KEYWORD_IPV4: u64 = 0x10;
const KEYWORD_IPV6: u64 = 0x20;
const LEVEL_INFORMATIONAL: u8 = 4;

const NETWORK_DATA_EVENT_IDS: [u16; 8] = [10, 11, 26, 27, 42, 43, 58, 59];

struct SharedState {
    aggregator: TrafficAggregator,
    resolver: ProcessResolver,
}

fn direction_for_event_id(event_id: u16) -> Option<Direction> {
    match event_id {
        10 | 26 | 42 | 58 => Some(Direction::Upload),
        11 | 27 | 43 | 59 => Some(Direction::Download),
        _ => None,
    }
}

fn handle_etw_event(record: &EventRecord, schema_locator: &SchemaLocator, state: &Mutex<SharedState>) {
    let Some(direction) = direction_for_event_id(record.event_id()) else {
        return;
    };

    let Ok(schema) = schema_locator.event_schema(record) else {
        return;
    };

    let parser = Parser::create(record, &schema);
    let Ok(size) = parser.try_parse::<u32>("size") else {
        return;
    };
    let pid = parser
        .try_parse::<u32>("PID")
        .unwrap_or_else(|_| record.process_id());

    if let Ok(mut guard) = state.lock() {
        let (_, start_time) = guard.resolver.resolve(pid);
        guard.aggregator.record_event(NetworkEvent {
            pid,
            start_time,
            direction,
            bytes: size as u64,
        });
    }
}

fn cleanup_stale_session() {
    match stop_trace_by_name(SESSION_NAME) {
        Ok(()) => {
            eprintln!("Stopped stale ETW session '{SESSION_NAME}' left over from a previous run.");
        }
        Err(TraceError::EtwNativeError(_)) => {
            // Session was not running (expected in normal startup).
        }
        Err(err) => {
            eprintln!("Warning: could not check/stop stale ETW session '{SESSION_NAME}': {err:?}");
        }
    }
}

fn print_table(rows: &[aggregator::ProcessTraffic], resolver: &mut ProcessResolver, elapsed_secs: f64) {
    println!(
        "\n{:<8} | {:<28} | {:>10} | {:>10} | {:>13} | {:>11}",
        "PID", "process name", "KB/s down", "KB/s up", "total MB down", "total MB up"
    );
    println!("{}", "-".repeat(94));

    if rows.is_empty() {
        println!("(no network traffic observed yet)");
        return;
    }

    for row in rows {
        let (name, _) = resolver.resolve(row.pid);
        let kbps_down = bytes_to_kbps(row.interval_rx_bytes, elapsed_secs);
        let kbps_up = bytes_to_kbps(row.interval_tx_bytes, elapsed_secs);
        let total_mb_down = bytes_to_mb(row.total_rx_bytes);
        let total_mb_up = bytes_to_mb(row.total_tx_bytes);

        println!(
            "{:<8} | {:<28} | {:>10.2} | {:>10.2} | {:>13.3} | {:>11.3}",
            row.pid,
            truncate_name(&name, 28),
            kbps_down,
            kbps_up,
            total_mb_down,
            total_mb_up
        );
    }
}

fn truncate_name(name: &str, max_chars: usize) -> String {
    let mut chars = name.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() && max_chars >= 3 {
        let prefix: String = name.chars().take(max_chars - 3).collect();
        format!("{prefix}...")
    } else {
        collected
    }
}

fn pause_if_own_console() {
    use windows::Win32::System::Console::GetConsoleProcessList;
    let mut pids = [0u32; 4];
    let count = unsafe { GetConsoleProcessList(&mut pids) };
    if count == 1 {
        eprintln!("\nPress Enter to exit...");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

fn exit_with_error(msg: &str) -> ! {
    eprintln!("{msg}");
    pause_if_own_console();
    std::process::exit(1);
}

fn main() {
    match process::is_elevated() {
        Ok(true) => {}
        Ok(false) => {
            exit_with_error(
                "Error: nettle-spike requires Administrator privileges to start a kernel network ETW session.\n\
                 Right-click nettle-spike.exe and choose 'Run as administrator', or run it from an elevated terminal.",
            );
        }
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to check Administrator privileges: {err}"
            ));
        }
    }

    cleanup_stale_session();

    let running = Arc::new(AtomicBool::new(true));
    let running_ctrlc = Arc::clone(&running);
    if let Err(err) = ctrlc::set_handler(move || {
        running_ctrlc.store(false, Ordering::SeqCst);
    }) {
        exit_with_error(&format!("Error: failed to install Ctrl+C handler: {err}"));
    }

    let state = Arc::new(Mutex::new(SharedState {
        aggregator: TrafficAggregator::new(),
        resolver: ProcessResolver::new(),
    }));
    let state_cb = Arc::clone(&state);

    let provider = Provider::by_guid(KERNEL_NETWORK_GUID)
        .any(KEYWORD_IPV4 | KEYWORD_IPV6)
        .level(LEVEL_INFORMATIONAL)
        .add_filter(EventFilter::ByEventIds(NETWORK_DATA_EVENT_IDS.to_vec()))
        .add_callback(move |record, schema_locator| {
            handle_etw_event(record, schema_locator, &state_cb);
        })
        .build();

    let trace = match UserTrace::new()
        .named(SESSION_NAME.to_string())
        .enable(provider)
        .start_and_process()
    {
        Ok(t) => t,
        Err(err) => {
            exit_with_error(&format!(
                "Error: failed to start ETW session '{SESSION_NAME}': {err:?}"
            ));
        }
    };

    println!("Listening to Microsoft-Windows-Kernel-Network (session '{SESSION_NAME}'). Press Ctrl+C to stop.");

    let mut last_tick = Instant::now();
    while running.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(100));
        let now = Instant::now();
        let elapsed = now.duration_since(last_tick);
        if elapsed >= Duration::from_secs(1) {
            last_tick = now;
            if let Ok(mut guard) = state.lock() {
                let rows = guard.aggregator.snapshot_and_reset_interval(10);
                print_table(&rows, &mut guard.resolver, elapsed.as_secs_f64());
            }
        }
    }

    println!("\nStopping ETW session '{SESSION_NAME}'...");
    if let Err(err) = trace.stop() {
        eprintln!("Warning: error while stopping ETW session: {err:?}");
    }
}
