// SPDX-License-Identifier: GPL-3.0-or-later
//! The speed limit of the whole computer: what the user set, what automatic rules add to it, and
//! which network adapters are counted.
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nettle_rules::{MAX_RATE, MIN_RATE};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::*;
use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
use windows::Win32::Networking::WinSock::AF_UNSPEC;

use crate::computer_engine::DirectionLimit;
use crate::speed_limits::{assets, save_file};

/// How soon to try again after the limiter stopped by itself.
const RETRY: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rates {
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
}

impl Rates {
    fn get(&self, outbound: bool) -> Option<u64> {
        if outbound {
            self.upload_bps
        } else {
            self.download_bps
        }
    }
    fn is_valid(&self) -> bool {
        [self.download_bps, self.upload_bps]
            .into_iter()
            .flatten()
            .all(|r| (MIN_RATE..=MAX_RATE).contains(&r))
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComputerStatus {
    #[serde(flatten)]
    pub manual: Rates,
    pub active_download_bps: Option<u64>,
    pub active_upload_bps: Option<u64>,
    pub source: Option<&'static str>,
    pub available: bool,
    pub error: Option<String>,
}

/// A network adapter that is connected and has an address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Adapter {
    pub index: u32,
    pub if_type: u32,
    pub hardware: bool,
    pub gateway: bool,
    pub description: String,
}

const IF_TYPE_LOOPBACK: u32 = 24;
const IF_TYPE_PPP: u32 = 23;
const IF_TYPE_TUNNEL: u32 = 131;

/// `description` is in lower case.
pub(crate) fn is_vpn(if_type: u32, description: &str) -> bool {
    matches!(if_type, IF_TYPE_PPP | IF_TYPE_TUNNEL)
        || [
            "vpn",
            "tunnel",
            "wintun",
            "wireguard",
            "tap-",
            "tap adapter",
            "zerotier",
            "tailscale",
        ]
        .iter()
        .any(|w| description.contains(w))
}

/// The adapters whose traffic is not counted, because it is seen a second time on another one.
///
/// Traffic in a VPN leaves the PC through a real adapter, where it is counted. An adapter is real if
/// it is hardware, or a switch, team or bridge of Windows that took over the address of the hardware.
/// PPP is a VPN if a real adapter leads to the internet, and otherwise the internet connection itself
/// (PPPoE). If no adapter would be counted, all are.
pub fn not_counted(adapters: &[Adapter]) -> Vec<u32> {
    let is_real = |a: &Adapter| {
        let name = a.description.to_lowercase();
        !is_vpn(a.if_type, &name)
            && (a.hardware
                || ["hyper-v", "multiplexor", "bridge"]
                    .iter()
                    .any(|w| name.contains(w)))
    };
    let is_ppp = |a: &Adapter| a.if_type == IF_TYPE_PPP;
    let mut skip: Vec<u32> = if adapters.iter().any(|a| is_real(a) && a.gateway) {
        adapters
            .iter()
            .filter(|a| !is_real(a))
            .map(|a| a.index)
            .collect()
    } else if adapters.iter().any(is_ppp) {
        adapters
            .iter()
            .filter(|a| !is_real(a) && !is_ppp(a))
            .map(|a| a.index)
            .collect()
    } else {
        Vec::new()
    };
    skip.sort_unstable();
    skip.dedup();
    skip
}

/// What `read` makes of each network adapter. None if Windows does not tell.
pub(crate) fn each_adapter<T>(
    flags: GET_ADAPTERS_ADDRESSES_FLAGS,
    read: impl Fn(&IP_ADAPTER_ADDRESSES_LH) -> Option<T>,
) -> Option<Vec<T>> {
    let mut size = 16 * 1024u32;
    let mut buffer: Vec<usize> = Vec::new();
    for _ in 0..4 {
        buffer.resize((size as usize).div_ceil(size_of::<usize>()), 0);
        // SAFETY: the buffer has at least `size` bytes and is aligned for the list.
        let code = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                None,
                Some(buffer.as_mut_ptr().cast()),
                &mut size,
            )
        };
        if code == ERROR_BUFFER_OVERFLOW.0 {
            continue;
        }
        if code != NO_ERROR.0 {
            return None;
        }
        let mut adapters = Vec::new();
        let mut next = buffer.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
        // SAFETY: Windows filled the buffer with a list whose pointers stay inside it.
        while let Some(a) = unsafe { next.as_ref() } {
            next = a.Next;
            if a.IfType != IF_TYPE_LOOPBACK {
                adapters.extend(read(a));
            }
        }
        return Some(adapters);
    }
    None
}

pub(crate) fn is_connected(a: &IP_ADAPTER_ADDRESSES_LH) -> bool {
    a.OperStatus == IfOperStatusUp && !a.FirstUnicastAddress.is_null()
}

fn read_adapters() -> Option<Vec<Adapter>> {
    each_adapter(GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_DNS_SERVER, |a| {
        if !is_connected(a) {
            return None;
        }
        // SAFETY: a member of a union of plain numbers.
        let v4 = unsafe { a.Anonymous1.Anonymous.IfIndex };
        let index = if v4 != 0 { v4 } else { a.Ipv6IfIndex };
        let mut row = MIB_IF_ROW2 {
            InterfaceIndex: index,
            ..Default::default()
        };
        // SAFETY: `row` is valid during the call. HardwareInterface is the first flag.
        let hardware = unsafe { GetIfEntry2(&mut row) } == NO_ERROR
            && row.InterfaceAndOperStatusFlags._bitfield & 1 != 0;
        // SAFETY: a text of Windows that ends with a zero, or null.
        let description = if a.Description.is_null() {
            String::new()
        } else {
            unsafe { a.Description.to_string() }.unwrap_or_default()
        };
        Some(Adapter {
            index,
            if_type: a.IfType,
            hardware,
            gateway: !a.FirstGatewayAddress.is_null(),
            description,
        })
    })
}

/// A running limit of one direction.
pub trait Limit: Send {
    fn set_rate(&self, rate: u64);
    fn failure(&self) -> Option<String>;
}
impl Limit for DirectionLimit {
    fn set_rate(&self, rate: u64) {
        DirectionLimit::set_rate(self, rate);
    }
    fn failure(&self) -> Option<String> {
        DirectionLimit::failure(self)
    }
}

/// What this module needs from Windows.
pub trait System: Send + Sync {
    fn adapters(&self) -> Option<Vec<Adapter>>;
    fn start(&self, outbound: bool, skip: &[u32], rate: u64) -> Result<Box<dyn Limit>, String>;
    fn check(&self) -> Result<(), String>;
}

pub struct ThisPc;
impl System for ThisPc {
    fn adapters(&self) -> Option<Vec<Adapter>> {
        read_adapters()
    }
    fn start(&self, outbound: bool, skip: &[u32], rate: u64) -> Result<Box<dyn Limit>, String> {
        DirectionLimit::start(outbound, skip, rate).map(|limit| Box::new(limit) as Box<dyn Limit>)
    }
    fn check(&self) -> Result<(), String> {
        assets()
    }
}

struct Running {
    limit: Box<dyn Limit>,
    skip: Vec<u32>,
}

#[derive(Default)]
struct State {
    manual: Rates,
    auto: Rates,
    /// Download and upload.
    running: [Option<Running>; 2],
    /// Traffic is not limited because of this, and when to try again.
    error: Option<(String, Instant)>,
    config_error: Option<String>,
    stopped: bool,
}

impl State {
    /// The lower one of the two, and whether an automatic rule won.
    fn active(&self, outbound: bool) -> Option<(u64, bool)> {
        let manual = self.manual.get(outbound).map(|r| (r, false));
        let auto = self.auto.get(outbound).map(|r| (r, true));
        manual.into_iter().chain(auto).min()
    }
}

pub struct ComputerLimit {
    path: PathBuf,
    system: Box<dyn System>,
    state: Mutex<State>,
}

impl ComputerLimit {
    pub fn new(path: PathBuf, system: Box<dyn System>) -> Self {
        let mut state = State::default();
        if path.exists() {
            let loaded = std::fs::read(&path)
                .map_err(|e| e.to_string())
                .and_then(|data| serde_json::from_slice::<Rates>(&data).map_err(|e| e.to_string()));
            match loaded {
                Ok(rates) if rates.is_valid() => state.manual = rates,
                Ok(_) => {
                    state.config_error =
                        Some("The saved speed limit of the computer is not valid.".into())
                }
                Err(e) => {
                    state.config_error = Some(format!(
                        "The speed limit of the computer could not be read: {e}"
                    ))
                }
            }
        }
        let limit = Self {
            path,
            system,
            state: Mutex::new(state),
        };
        let _ = limit.apply(&mut limit.state());
        limit
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Makes what runs match what is wanted. Open connections notice nothing.
    fn apply(&self, state: &mut State) -> Result<(), String> {
        let wanted =
            [state.active(false), state.active(true)].map(|a| a.filter(|_| !state.stopped));
        if wanted == [None, None] {
            state.running = [None, None];
            state.error = None;
            return Ok(());
        }
        let adapters = self.system.adapters();
        let result = (|| -> Result<(), String> {
            for (outbound, wanted) in [false, true].into_iter().zip(wanted) {
                let running = &mut state.running[usize::from(outbound)];
                let Some((rate, _)) = wanted else {
                    *running = None;
                    continue;
                };
                let old = running.as_ref().map(|r| &r.skip);
                let skip = adapters
                    .as_deref()
                    .map(not_counted)
                    .or_else(|| old.cloned())
                    .unwrap_or_default();
                match running {
                    Some(r) if r.skip == skip => r.limit.set_rate(rate),
                    // The new one is there before the old one goes, so nothing passes in between.
                    _ => {
                        *running = Some(Running {
                            limit: self.system.start(outbound, &skip, rate)?,
                            skip,
                        })
                    }
                }
            }
            Ok(())
        })();
        match &result {
            Ok(()) => state.error = None,
            Err(e) => fail(state, e),
        }
        result
    }

    pub fn set(&self, rates: Rates) -> Result<ComputerStatus, String> {
        if !rates.is_valid() {
            return Err("Speeds go from 64 KiB/s to 1 GiB/s.".into());
        }
        let mut state = self.state();
        let old = std::mem::replace(&mut state.manual, rates);
        let result = self
            .apply(&mut state)
            .map_err(|e| format!("The speed limit could not be started: {e}"))
            .and_then(|()| {
                let data = serde_json::to_vec_pretty(&rates).map_err(|e| e.to_string())?;
                save_file(&self.path, &data)
                    .map_err(|e| format!("The speed limit could not be saved: {e}"))
            });
        if let Err(error) = result {
            state.manual = old;
            let _ = self.apply(&mut state);
            return Err(error);
        }
        state.config_error = None;
        drop(state);
        Ok(self.status())
    }

    /// Turns the limit of the user off, also if that cannot be saved. Returns whether there was one.
    pub fn clear(&self) -> Result<bool, String> {
        let mut state = self.state();
        let old = std::mem::take(&mut state.manual);
        let _ = self.apply(&mut state);
        // A damaged file has no effect, and is kept for the user.
        if state.config_error.is_none() && self.path.exists() {
            let data = serde_json::to_vec_pretty(&state.manual).map_err(|e| e.to_string())?;
            save_file(&self.path, &data)
                .map_err(|e| format!("The speed limit could not be saved: {e}"))?;
        }
        Ok(old != Rates::default())
    }

    /// The limits of the automatic rules that are active now.
    pub fn set_auto(&self, rates: Rates) {
        let mut state = self.state();
        if state.auto != rates {
            state.auto = rates;
            let _ = self.apply(&mut state);
        }
    }

    /// Follows adapters that come and go, and notices when the limiter stopped. Call it every few
    /// seconds.
    pub fn tick(&self) {
        let mut state = self.state();
        notice_failure(&mut state);
        if state
            .error
            .as_ref()
            .is_none_or(|(_, retry)| Instant::now() >= *retry)
        {
            let _ = self.apply(&mut state);
        }
    }

    /// Avoid loading the driver just to read the two caps on every priority tick.
    pub(crate) fn active_rates(&self) -> Rates {
        let state = self.state();
        let rate = |out: bool| {
            state.running[usize::from(out)]
                .as_ref()
                .and_then(|_| state.active(out).map(|r| r.0))
        };
        Rates {
            download_bps: rate(false),
            upload_bps: rate(true),
        }
    }

    pub fn status(&self) -> ComputerStatus {
        let available = self.system.check();
        let mut state = self.state();
        notice_failure(&mut state);
        let active = [false, true].map(|outbound| {
            state
                .active(outbound)
                .filter(|_| state.running[usize::from(outbound)].is_some())
        });
        let auto = active.iter().flatten().any(|(_, auto)| *auto);
        ComputerStatus {
            manual: state.manual,
            active_download_bps: active[0].map(|a| a.0),
            active_upload_bps: active[1].map(|a| a.0),
            source: active
                .iter()
                .flatten()
                .next()
                .map(|_| if auto { "auto" } else { "manual" }),
            available: available.is_ok(),
            error: state
                .config_error
                .clone()
                .or(available.err())
                .or_else(|| state.error.as_ref().map(|e| e.0.clone())),
        }
    }

    /// Why the limits that should apply now do not.
    pub fn failure(&self) -> Option<String> {
        self.state().error.as_ref().map(|e| e.0.clone())
    }

    pub fn stop(&self) {
        let mut state = self.state();
        state.stopped = true;
        let _ = self.apply(&mut state);
    }
}

fn fail(state: &mut State, error: &str) {
    state.running = [None, None];
    state.error = Some((
        format!("The speed limit of the computer is not working: {error}"),
        Instant::now() + RETRY,
    ));
}

fn notice_failure(state: &mut State) {
    if let Some(error) = state
        .running
        .iter()
        .flatten()
        .find_map(|r| r.limit.failure())
    {
        fail(state, &error);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    fn adapter(
        index: u32,
        if_type: u32,
        hardware: bool,
        gateway: bool,
        description: &str,
    ) -> Adapter {
        Adapter {
            index,
            if_type,
            hardware,
            gateway,
            description: description.into(),
        }
    }

    #[test]
    fn a_vpn_is_counted_once_and_everything_else_too() {
        let lan = adapter(1, 6, true, true, "Intel(R) Ethernet Connection I219-V");
        let wifi = adapter(2, 71, true, true, "Intel(R) Wi-Fi 6 AX201");
        let wireguard = adapter(3, 53, false, false, "WireGuard Tunnel");
        let wintun = adapter(4, 53, false, true, "Some Userspace Adapter");
        let tap = adapter(5, 6, true, true, "TAP-Windows Adapter V9");
        let switch = adapter(6, 6, false, true, "Hyper-V Virtual Ethernet Adapter #2");
        let ppp = adapter(7, 23, false, true, "My connection");
        let teredo = adapter(8, 131, false, false, "Teredo Tunneling Pseudo-Interface");
        let other = adapter(9, 6, false, false, "Company Virtual Miniport");
        let idle = adapter(10, 6, true, false, "Realtek PCIe GbE Family Controller");
        let skip = |adapters: &[&Adapter]| -> Vec<u32> {
            not_counted(&adapters.iter().map(|a| (*a).clone()).collect::<Vec<_>>())
        };
        const NONE: [u32; 0] = [];
        assert_eq!(skip(&[&lan, &wifi]), NONE);
        assert_eq!(
            skip(&[&wireguard, &lan, &tap, &wintun, &teredo, &other]),
            [3, 4, 5, 8, 9]
        );
        // An external switch has the address of the hardware.
        assert_eq!(skip(&[&switch, &wireguard]), [3]);
        // A VPN over a real adapter, or the PPPoE connection itself, also with a VPN in it.
        assert_eq!(skip(&[&lan, &ppp]), [7]);
        assert_eq!(skip(&[&idle, &ppp]), NONE);
        assert_eq!(skip(&[&idle, &ppp, &wireguard]), [3]);
        // Nothing known leads to the internet: count everything.
        assert_eq!(skip(&[&idle, &other, &wireguard]), NONE);
        assert_eq!(skip(&[]), NONE);
    }

    #[test]
    fn reads_the_adapters_of_this_pc() {
        read_adapters().unwrap();
    }

    #[derive(Default)]
    pub struct Calls {
        pub adapters: Vec<Adapter>,
        /// Outbound, skipped adapters and speed of each start.
        pub starts: Vec<(bool, Vec<u32>, u64)>,
        pub rates: Vec<u64>,
        pub running: usize,
        pub refuse: Option<String>,
        pub failure: Option<String>,
    }
    #[derive(Clone, Default)]
    pub struct FakePc(pub Arc<Mutex<Calls>>);
    impl FakePc {
        pub fn calls(&self) -> MutexGuard<'_, Calls> {
            self.0.lock().unwrap()
        }
    }
    struct FakeLimit(FakePc);
    impl Limit for FakeLimit {
        fn set_rate(&self, rate: u64) {
            self.0.calls().rates.push(rate);
        }
        fn failure(&self) -> Option<String> {
            self.0.calls().failure.clone()
        }
    }
    impl Drop for FakeLimit {
        fn drop(&mut self) {
            self.0.calls().running -= 1;
        }
    }
    impl System for FakePc {
        fn adapters(&self) -> Option<Vec<Adapter>> {
            Some(self.calls().adapters.clone())
        }
        fn start(&self, outbound: bool, skip: &[u32], rate: u64) -> Result<Box<dyn Limit>, String> {
            let mut calls = self.calls();
            if let Some(error) = &calls.refuse {
                return Err(error.clone());
            }
            calls.starts.push((outbound, skip.to_vec(), rate));
            calls.running += 1;
            Ok(Box::new(FakeLimit(self.clone())))
        }
        fn check(&self) -> Result<(), String> {
            Ok(())
        }
    }

    fn rates(download_bps: Option<u64>, upload_bps: Option<u64>) -> Rates {
        Rates {
            download_bps,
            upload_bps,
        }
    }

    fn file(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "nettle-computer-{name}-{}-{}.json",
            std::process::id(),
            rand::random::<u32>()
        ))
    }

    #[test]
    fn the_lower_limit_applies_and_the_manual_one_stays() {
        let (pc, path) = (FakePc::default(), file("lower"));
        let limit = ComputerLimit::new(path.clone(), Box::new(pc.clone()));
        limit.tick();
        assert!(
            pc.calls().starts.is_empty(),
            "nothing is loaded before it is used"
        );
        assert!(limit.set(rates(Some(1), None)).is_err());
        let status = limit.set(rates(Some(1_000_000), None)).unwrap();
        assert_eq!(
            (
                status.active_download_bps,
                status.active_upload_bps,
                status.source
            ),
            (Some(1_000_000), None, Some("manual"))
        );
        limit.set_auto(rates(Some(500_000), Some(200_000)));
        let status = limit.status();
        assert_eq!(
            (
                status.active_download_bps,
                status.active_upload_bps,
                status.source
            ),
            (Some(500_000), Some(200_000), Some("auto"))
        );
        assert_eq!(status.manual, rates(Some(1_000_000), None));
        // The speed changes without a new start.
        assert_eq!(
            pc.calls().starts,
            [(false, vec![], 1_000_000), (true, vec![], 200_000)]
        );
        limit.set_auto(Rates::default());
        assert_eq!(
            (limit.status().source, pc.calls().running),
            (Some("manual"), 1)
        );

        let again = ComputerLimit::new(path.clone(), Box::new(pc.clone()));
        assert_eq!(again.status().active_download_bps, Some(1_000_000));
        again.set(Rates::default()).unwrap();
        again.stop();
        limit.stop();
        assert_eq!(pc.calls().running, 0);
        limit.tick();
        limit.set_auto(rates(Some(500_000), None));
        assert_eq!(pc.calls().running, 0, "stays stopped");
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn follows_adapters_and_starts_again_only_then() {
        let (pc, path) = (FakePc::default(), file("adapters"));
        pc.calls().adapters = vec![adapter(1, 6, true, true, "LAN")];
        let limit = ComputerLimit::new(path.clone(), Box::new(pc.clone()));
        limit.set(rates(Some(1_000_000), Some(1_000_000))).unwrap();
        limit.tick();
        limit.tick();
        assert_eq!(pc.calls().starts.len(), 2);
        pc.calls()
            .adapters
            .push(adapter(3, 53, false, false, "WireGuard Tunnel"));
        limit.tick();
        limit.tick();
        assert_eq!(
            pc.calls().starts[2..],
            [(false, vec![3], 1_000_000), (true, vec![3], 1_000_000)]
        );
        assert_eq!(pc.calls().running, 2);
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_failure_releases_everything_and_is_reported() {
        let (pc, path) = (FakePc::default(), file("failure"));
        let limit = ComputerLimit::new(path.clone(), Box::new(pc.clone()));
        limit.set(rates(Some(1_000_000), Some(1_000_000))).unwrap();
        pc.calls().failure = Some("driver gone".into());
        limit.tick();
        assert_eq!(pc.calls().running, 0);
        let status = limit.status();
        assert!(
            status.error.unwrap().contains("driver gone")
                && status.active_download_bps.is_none()
                && status.source.is_none()
        );
        pc.calls().failure = None;
        limit.tick();
        assert_eq!(pc.calls().running, 0, "waits before it tries again");
        limit.state().error.as_mut().unwrap().1 = Instant::now();
        limit.tick();
        assert_eq!((pc.calls().running, limit.failure()), (2, None));

        // A limit that cannot start is not saved, and turning it off always works.
        limit.set(Rates::default()).unwrap();
        pc.calls().refuse = Some("blocked".into());
        assert!(limit
            .set(rates(None, Some(1_000_000)))
            .unwrap_err()
            .contains("blocked"));
        assert_eq!(
            (limit.status().manual, limit.failure()),
            (Rates::default(), None)
        );
        limit.set(Rates::default()).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn a_damaged_file_is_reported_and_kept_until_the_user_saves() {
        for damaged in ["{", "[]", r#"{"download_bps":5}"#] {
            let (pc, path) = (FakePc::default(), file("damaged"));
            std::fs::write(&path, damaged).unwrap();
            let limit = ComputerLimit::new(path.clone(), Box::new(pc.clone()));
            limit.tick();
            assert!(limit.status().error.is_some() && pc.calls().running == 0);
            assert_eq!(std::fs::read_to_string(&path).unwrap(), damaged);
            assert_eq!(limit.set(rates(None, Some(MIN_RATE))).unwrap().error, None);
            std::fs::remove_file(path).unwrap();
        }
    }
}
