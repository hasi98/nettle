// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows ETW network capture (`Microsoft-Windows-Kernel-Network`).
//!
//! Provider metadata (verified via `wevtutil gp Microsoft-Windows-Kernel-Network /ge:true /gm:true`):
//! - Provider GUID: `{7DD42A49-5329-4832-8DFD-43D979153A88}`
//! - Keywords: `0x10` (`KERNEL_NETWORK_KEYWORD_IPV4`), `0x20` (`KERNEL_NETWORK_KEYWORD_IPV6`)
//! - Level: `4` (`win:Informational`)
//! - Event IDs:
//!   - `10` / `26`: TCPv4 / TCPv6 Data sent
//!   - `11` / `27`: TCPv4 / TCPv6 Data received
//!   - `42` / `58`: UDPv4 / UDPv6 Data sent
//!   - `43` / `59`: UDPv4 / UDPv6 Data received

use std::fmt;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ferrisetw::parser::Parser;
use ferrisetw::provider::{EventFilter, Provider};
use ferrisetw::schema_locator::SchemaLocator;
use ferrisetw::trace::{stop_trace_by_name, TraceError, UserTrace};
use ferrisetw::EventRecord;
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, HANDLE};
use windows::Win32::Security::{
    GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY,
};
use windows::Win32::System::Console::GetConsoleProcessList;
use windows::Win32::System::Diagnostics::Etw::{
    ControlTraceW, CONTROLTRACE_HANDLE, EVENT_TRACE_CONTROL, EVENT_TRACE_CONTROL_FLUSH,
    EVENT_TRACE_CONTROL_QUERY, EVENT_TRACE_PROPERTIES,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use crate::config::CaptureConfig;
use crate::dns::{DnsAnswerEvent, DNS_CLIENT_GUID, DNS_EVENT_QUERY_COMPLETED};

const KERNEL_NETWORK_GUID: &str = "7dd42a49-5329-4832-8dfd-43d979153a88";
const KEYWORD_IPV4: u64 = 0x10;
const KEYWORD_IPV6: u64 = 0x20;
const LEVEL_INFORMATIONAL: u8 = 4;
/// `DNS_QUERY_NO_WIRE_QUERY`: answer from the cache only.
const DNS_QUERY_NO_WIRE_QUERY: u64 = 0x10;
const NETWORK_DATA_EVENT_IDS: [u16; 8] = [10, 11, 26, 27, 42, 43, 58, 59];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    Download,
    Upload,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tcp,
    Udp,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp => "tcp",
            Protocol::Udp => "udp",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureEvent {
    pub pid: u32,
    pub direction: Direction,
    pub bytes: u64,
    pub proto: Protocol,
    pub local_addr: Option<IpAddr>,
    pub local_port: Option<u16>,
    pub remote_addr: Option<IpAddr>,
    pub remote_port: Option<u16>,
    /// UTC unix timestamp in seconds.
    pub timestamp: i64,
}

#[derive(Debug)]
pub enum CaptureError {
    Trace(TraceError),
}

impl fmt::Display for CaptureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CaptureError::Trace(err) => write!(f, "ETW trace error: {err:?}"),
        }
    }
}

impl std::error::Error for CaptureError {}

impl From<TraceError> for CaptureError {
    fn from(err: TraceError) -> Self {
        CaptureError::Trace(err)
    }
}

pub struct EtwCapture {
    session_name: String,
    trace: UserTrace,
    parse_errors: Arc<AtomicU64>,
}

impl EtwCapture {
    pub fn start<F>(config: CaptureConfig, on_event: F) -> Result<Self, CaptureError>
    where
        F: Fn(CaptureEvent) + Send + Sync + 'static,
    {
        Self::start_with_dns(config, on_event, |_| {})
    }

    pub fn start_with_dns<F, D>(
        config: CaptureConfig,
        on_event: F,
        on_dns: D,
    ) -> Result<Self, CaptureError>
    where
        F: Fn(CaptureEvent) + Send + Sync + 'static,
        D: Fn(DnsAnswerEvent) + Send + Sync + 'static,
    {
        let parse_errors = Arc::new(AtomicU64::new(0));
        let parse_errors_cb = Arc::clone(&parse_errors);
        let exclude_loopback = config.exclude_loopback;

        let network_provider = Provider::by_guid(KERNEL_NETWORK_GUID)
            .any(KEYWORD_IPV4 | KEYWORD_IPV6)
            .level(LEVEL_INFORMATIONAL)
            .add_filter(EventFilter::ByEventIds(NETWORK_DATA_EVENT_IDS.to_vec()))
            .add_callback(move |record, schema_locator| {
                if let Some(ev) =
                    parse_etw_record(record, schema_locator, exclude_loopback, &parse_errors_cb)
                {
                    on_event(ev);
                }
            })
            .build();

        let dns_provider = Provider::by_guid(DNS_CLIENT_GUID)
            .level(LEVEL_INFORMATIONAL)
            .add_filter(EventFilter::ByEventIds(vec![DNS_EVENT_QUERY_COMPLETED]))
            .add_callback(move |record, schema_locator| {
                if let Some(ev) = parse_dns_record(record, schema_locator) {
                    on_dns(ev);
                }
            })
            .build();

        let trace = UserTrace::new()
            .named(config.session_name.clone())
            .enable(network_provider)
            .enable(dns_provider)
            .start_and_process()?;

        Ok(Self {
            session_name: config.session_name,
            trace,
            parse_errors,
        })
    }

    /// Returns total lost/dropped events (ETW session lost events + buffer losses + parse failures).
    pub fn lost_events_count(&self) -> u64 {
        self.parse_errors.load(Ordering::Relaxed) + query_etw_lost_events(&self.session_name)
    }

    pub fn stop(self) -> Result<(), CaptureError> {
        let lost = self.lost_events_count();
        if lost > 0 {
            tracing::warn!(
                session = %self.session_name,
                lost_events = lost,
                "ETW session reported lost/dropped events"
            );
        }
        self.trace.stop()?;
        Ok(())
    }
}

pub fn stop_stale_session(session_name: &str) -> Result<bool, CaptureError> {
    match stop_trace_by_name(session_name) {
        Ok(()) => Ok(true),
        Err(TraceError::EtwNativeError(_)) => Ok(false),
        Err(err) => Err(CaptureError::Trace(err)),
    }
}

pub fn is_elevated() -> Result<bool, String> {
    let mut token = HANDLE::default();
    unsafe {
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)
            .map_err(|e| format!("OpenProcessToken failed: {e}"))?;
    }

    let mut elevation = TOKEN_ELEVATION::default();
    let mut returned_len = 0u32;
    let res = unsafe {
        GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut TOKEN_ELEVATION as *mut _),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut returned_len,
        )
    };
    unsafe {
        let _ = CloseHandle(token);
    }
    res.map_err(|e| format!("GetTokenInformation(TokenElevation) failed: {e}"))?;
    Ok(elevation.TokenIsElevated != 0)
}

pub fn pause_if_own_console() {
    let mut pids = [0u32; 4];
    let count = unsafe { GetConsoleProcessList(&mut pids) };
    if count == 1 {
        eprintln!("\nPress Enter to exit...");
        let mut line = String::new();
        let _ = std::io::stdin().read_line(&mut line);
    }
}

fn classify_event_id(event_id: u16) -> Option<(Protocol, Direction)> {
    match event_id {
        10 | 26 => Some((Protocol::Tcp, Direction::Upload)),
        11 | 27 => Some((Protocol::Tcp, Direction::Download)),
        42 | 58 => Some((Protocol::Udp, Direction::Upload)),
        43 | 59 => Some((Protocol::Udp, Direction::Download)),
        _ => None,
    }
}

/// Maps raw `Microsoft-Windows-Kernel-Network` ETW endpoints (`saddr`/`sport`, `daddr`/`dport`)
/// to `(local_addr, local_port, remote_addr, remote_port)`.
///
/// In `Microsoft-Windows-Kernel-Network` (TCPv4 10/11, TCPv6 26/27, UDPv4 42/43, UDPv6 58/59),
/// `saddr`/`sport` is always the local socket endpoint and `daddr`/`dport` is always the remote
/// peer endpoint for both send and receive events.
pub fn map_etw_endpoints(
    _direction: Direction,
    saddr: Option<IpAddr>,
    sport: Option<u16>,
    daddr: Option<IpAddr>,
    dport: Option<u16>,
) -> (Option<IpAddr>, Option<u16>, Option<IpAddr>, Option<u16>) {
    (saddr, sport, daddr, dport)
}

fn parse_etw_record(
    record: &EventRecord,
    schema_locator: &SchemaLocator,
    exclude_loopback: bool,
    parse_errors: &AtomicU64,
) -> Option<CaptureEvent> {
    let (proto, direction) = classify_event_id(record.event_id())?;

    let schema = match schema_locator.event_schema(record) {
        Ok(s) => s,
        Err(_) => {
            parse_errors.fetch_add(1, Ordering::Relaxed);
            return None;
        }
    };

    let parser = Parser::create(record, &schema);
    let Ok(size) = parser.try_parse::<u32>("size") else {
        parse_errors.fetch_add(1, Ordering::Relaxed);
        return None;
    };

    let pid = parser
        .try_parse::<u32>("PID")
        .unwrap_or_else(|_| record.process_id());

    let saddr = parser.try_parse::<IpAddr>("saddr").ok();
    let daddr = parser.try_parse::<IpAddr>("daddr").ok();
    // In Microsoft-Windows-Kernel-Network, sport/dport use OutTypePort (network byte order).
    let sport = parser.try_parse::<u16>("sport").ok().map(u16::from_be);
    let dport = parser.try_parse::<u16>("dport").ok().map(u16::from_be);

    tracing::trace!(
        event_id = record.event_id(),
        ?direction,
        pid,
        ?saddr,
        ?sport,
        ?daddr,
        ?dport,
        size,
        "raw ETW network event"
    );

    let (local_addr, local_port, remote_addr, remote_port) =
        map_etw_endpoints(direction, saddr, sport, daddr, dport);

    if exclude_loopback && is_loopback_pair(local_addr, remote_addr) {
        return None;
    }

    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    Some(CaptureEvent {
        pid,
        direction,
        bytes: size as u64,
        proto,
        local_addr,
        local_port,
        remote_addr,
        remote_port,
        timestamp,
    })
}

pub fn is_loopback_pair(local_addr: Option<IpAddr>, remote_addr: Option<IpAddr>) -> bool {
    local_addr.is_some_and(|a| a.is_loopback()) || remote_addr.is_some_and(|a| a.is_loopback())
}

fn parse_dns_record(record: &EventRecord, schema_locator: &SchemaLocator) -> Option<DnsAnswerEvent> {
    if record.event_id() != DNS_EVENT_QUERY_COMPLETED {
        return None;
    }
    let schema = schema_locator.event_schema(record).ok()?;
    let parser = Parser::create(record, &schema);
    let query_name = parser.try_parse::<String>("QueryName").ok()?;
    let query_results = parser.try_parse::<String>("QueryResults").ok()?;
    let options = parser.try_parse::<u64>("QueryOptions").unwrap_or(0);
    let timestamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    Some(DnsAnswerEvent {
        // A program that only lists the DNS cache did not ask for these names itself.
        pid: if options & DNS_QUERY_NO_WIRE_QUERY != 0 { 0 } else { record.process_id() },
        query_name,
        query_results,
        timestamp,
        ttl_secs: None,
    })
}

/// Asks Windows to hand over what it has recorded now. Otherwise it does that once a second. An
/// error means that nothing is recorded.
pub fn flush(session_name: &str) -> Result<(), String> {
    control(session_name, EVENT_TRACE_CONTROL_FLUSH, |_| ())
}

fn query_etw_lost_events(session_name: &str) -> u64 {
    let lost = control(session_name, EVENT_TRACE_CONTROL_QUERY, |props| {
        (props.EventsLost as u64).saturating_add(props.RealTimeBuffersLost as u64)
    });
    lost.unwrap_or(0)
}

fn control<T>(
    session_name: &str,
    code: EVENT_TRACE_CONTROL,
    read: impl Fn(&EVENT_TRACE_PROPERTIES) -> T,
) -> Result<T, String> {
    let wide_name: Vec<u16> = session_name.encode_utf16().chain(std::iter::once(0)).collect();
    // Allocate EVENT_TRACE_PROPERTIES plus room for session name (up to 1024 wchars).
    let name_bytes = wide_name.len() * std::mem::size_of::<u16>();
    let struct_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total_size = struct_size + name_bytes + 1024;
    // Words, as the structure needs an aligned buffer.
    let mut buffer = vec![0u64; total_size.div_ceil(8)];

    let props = unsafe { &mut *(buffer.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = total_size as u32;
    props.LoggerNameOffset = struct_size as u32;

    let status = unsafe {
        ControlTraceW(CONTROLTRACE_HANDLE::default(), PCWSTR(wide_name.as_ptr()), props, code)
    };
    if status.is_ok() {
        Ok(read(props))
    } else {
        Err(windows::core::Error::from(status.to_hresult()).message())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn filters_loopback_addresses() {
        let v4_lo = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)));
        let v4_lo_other = Some(IpAddr::V4(Ipv4Addr::new(127, 0, 1, 5)));
        let v6_lo = Some(IpAddr::V6(Ipv6Addr::LOCALHOST));
        let v4_ext = Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));

        assert!(is_loopback_pair(v4_lo, v4_ext));
        assert!(is_loopback_pair(v4_ext, v4_lo_other));
        assert!(is_loopback_pair(v6_lo, v4_ext));
        assert!(!is_loopback_pair(v4_ext, v4_ext));
        assert!(!is_loopback_pair(None, None));
    }

    #[test]
    fn maps_etw_endpoints_for_send_and_receive_ipv4_and_ipv6() {
        let lan_v4 = Some(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 22)));
        let nasa_v4 = Some(IpAddr::V4(Ipv4Addr::new(198, 118, 240, 10)));
        let lan_v6 = Some(IpAddr::V6("2001:db8:1::22".parse::<Ipv6Addr>().unwrap()));
        let remote_v6 = Some(IpAddr::V6("2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap()));

        for event_id in [10u16, 11, 26, 27, 42, 43, 58, 59] {
            let (proto, dir) = classify_event_id(event_id).unwrap();
            let is_v6 = matches!(event_id, 26 | 27 | 58 | 59);
            let (saddr, daddr) = if is_v6 { (lan_v6, remote_v6) } else { (lan_v4, nasa_v4) };
            let (la, lp, ra, rp) = map_etw_endpoints(dir, saddr, Some(12116), daddr, Some(443));
            assert_eq!(la, saddr, "event {event_id} ({proto:?} {dir:?}) local_addr");
            assert_eq!(lp, Some(12116), "event {event_id} ({proto:?} {dir:?}) local_port");
            assert_eq!(ra, daddr, "event {event_id} ({proto:?} {dir:?}) remote_addr");
            assert_eq!(rp, Some(443), "event {event_id} ({proto:?} {dir:?}) remote_port");
        }
    }
}
