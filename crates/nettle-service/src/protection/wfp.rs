// SPDX-License-Identifier: GPL-3.0-or-later
//! The only place that talks to the Windows Filtering Platform.
//!
//! The session is dynamic: Windows removes everything in it when the handle closes or the process
//! ends, however it ends. Nettle adds only its own objects and changes no setting of Windows.
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::null_mut;
use std::sync::mpsc::SyncSender;

use windows::core::{w, Error, GUID, HRESULT, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{FWP_E_FILTER_NOT_FOUND, HANDLE, WIN32_ERROR};
use windows::Win32::NetworkManagement::WindowsFilteringPlatform::*;
use windows::Win32::Security::PSECURITY_DESCRIPTOR;
use windows::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

use super::filters::{Condition, Feature, Filter, Layer, FEATURES, SYSTEM};
use super::{pc, Blocked, Engine, Message};

/// Longer than Windows needs for a large list of countries.
const WAIT_MS: u32 = 15_000;
/// Before the usual ones, so that a blocked program is reported with our filter.
const FIRST_WEIGHT: u16 = 0xfff0;

fn check(what: &str, code: u32) -> Result<(), String> {
    if code == 0 {
        return Ok(());
    }
    let result = if code >> 31 == 1 {
        HRESULT(code as i32)
    } else {
        WIN32_ERROR(code).to_hresult()
    };
    let text = Error::from(result).message();
    Err(format!(
        "Windows did not {what}: {} (0x{code:08x})",
        text.trim()
    ))
}

/// Windows only reads the names, although the type allows more.
fn display(name: PCWSTR) -> FWPM_DISPLAY_DATA0 {
    FWPM_DISPLAY_DATA0 {
        name: PWSTR(name.0.cast_mut()),
        description: PWSTR::null(),
    }
}

pub struct Wfp {
    engine: HANDLE,
    provider: GUID,
    /// In the order of `FEATURES`.
    sublayers: [GUID; 3],
    /// The handle of the subscription, and what its callback uses.
    events: Option<(HANDLE, *mut SyncSender<Message>)>,
}

// SAFETY: the handle of a session may be used from any thread, one at a time, which `&mut self` and
// the lock of the owner ensure. The pointer is only used by the callback, and `SyncSender` is `Sync`.
unsafe impl Send for Wfp {}

impl Wfp {
    /// Fails if any part fails. What was made until then goes with the session.
    pub fn open(sender: SyncSender<Message>) -> Result<Self, String> {
        let session = FWPM_SESSION0 {
            displayData: display(w!("Nettle")),
            flags: FWPM_SESSION_FLAG_DYNAMIC,
            txnWaitTimeoutInMSec: WAIT_MS,
            ..Default::default()
        };
        let mut engine = HANDLE::default();
        // SAFETY: all pointers are valid during the call. No server name and no identity means this
        // PC and this account.
        check("open its filter platform", unsafe {
            FwpmEngineOpen0(
                PCWSTR::null(),
                RPC_C_AUTHN_WINNT,
                None,
                Some(&session),
                &mut engine,
            )
        })?;
        // New keys each time, so that another Nettle on this PC is not in the way.
        let key = || GUID::from_u128(rand::random());
        let mut wfp = Self {
            engine,
            provider: key(),
            sublayers: [key(), key(), key()],
            events: None,
        };
        wfp.transaction(|wfp| wfp.add_provider())?;
        wfp.subscribe(sender)?;
        Ok(wfp)
    }

    /// All of `work` happens, or nothing.
    fn transaction<T>(
        &mut self,
        work: impl FnOnce(&mut Self) -> Result<T, String>,
    ) -> Result<T, String> {
        // SAFETY: the handle is open as long as `self` lives. 0 means reading and writing.
        check("start a change of the filters", unsafe {
            FwpmTransactionBegin0(self.engine, 0)
        })?;
        let result = work(self).and_then(|done| {
            // SAFETY: as above.
            check("accept the change of the filters", unsafe {
                FwpmTransactionCommit0(self.engine)
            })?;
            Ok(done)
        });
        if result.is_err() {
            // SAFETY: as above. If there is no transaction any more, nothing happens.
            unsafe { FwpmTransactionAbort0(self.engine) };
        }
        result
    }

    fn add_provider(&mut self) -> Result<(), String> {
        let provider = FWPM_PROVIDER0 {
            providerKey: self.provider,
            displayData: display(w!("Nettle")),
            ..Default::default()
        };
        // SAFETY: the structure is valid during the call. No descriptor means the usual rights.
        check("add Nettle to its filter platform", unsafe {
            FwpmProviderAdd0(self.engine, &provider, PSECURITY_DESCRIPTOR::default())
        })?;
        for (i, feature) in FEATURES.into_iter().enumerate() {
            let sublayer = FWPM_SUBLAYER0 {
                subLayerKey: self.sublayers[i],
                displayData: display(name(feature)),
                providerKey: &mut self.provider,
                weight: FIRST_WEIGHT - i as u16,
                ..Default::default()
            };
            // SAFETY: the structure and the key it points to are valid during the call.
            check("add Nettle to its filter platform", unsafe {
                FwpmSubLayerAdd0(self.engine, &sublayer, PSECURITY_DESCRIPTOR::default())
            })?;
        }
        Ok(())
    }

    fn subscribe(&mut self, sender: SyncSender<Message>) -> Result<(), String> {
        let subscription = FWPM_NET_EVENT_SUBSCRIPTION0::default();
        let context = Box::into_raw(Box::new(sender));
        let mut events = HANDLE::default();
        // SAFETY: an empty subscription asks for all events. The context lives until the callback
        // cannot run any more, see `drop`.
        let code = unsafe {
            FwpmNetEventSubscribe0(
                self.engine,
                &subscription,
                Some(on_event),
                Some(context.cast_const().cast()),
                &mut events,
            )
        };
        if code != 0 {
            // SAFETY: made above, and nobody else has it.
            drop(unsafe { Box::from_raw(context) });
        } else {
            self.events = Some((events, context));
        }
        check("report blocked connections", code)
    }

    /// None if the filter is for programs that Windows cannot find now.
    fn add(&mut self, filter: &Filter) -> Result<Option<u64>, String> {
        let Some(mut conditions) = Conditions::new(&filter.conditions) else {
            return Ok(None);
        };
        let i = FEATURES
            .iter()
            .position(|f| *f == filter.feature)
            .unwrap_or(0);
        let row = FWPM_FILTER0 {
            displayData: display(name(filter.feature)),
            // Without more rights a permit never overrides the block of another product.
            flags: FWPM_FILTER_FLAG_NONE,
            providerKey: &mut self.provider,
            layerKey: layer(filter.layer),
            subLayerKey: self.sublayers[i],
            weight: FWP_VALUE0 {
                r#type: FWP_UINT8,
                Anonymous: FWP_VALUE0_0 {
                    uint8: filter.weight,
                },
            },
            numFilterConditions: conditions.rows.len() as u32,
            filterCondition: if conditions.rows.is_empty() {
                null_mut()
            } else {
                conditions.rows.as_mut_ptr()
            },
            action: FWPM_ACTION0 {
                r#type: if filter.block {
                    FWP_ACTION_BLOCK
                } else {
                    FWP_ACTION_PERMIT
                },
                ..Default::default()
            },
            ..Default::default()
        };
        let mut id = 0;
        // SAFETY: `row` points into `conditions` and `self`, which both live until after the call.
        // Windows copies what it needs.
        let code = unsafe {
            FwpmFilterAdd0(
                self.engine,
                &row,
                PSECURITY_DESCRIPTOR::default(),
                Some(&mut id),
            )
        };
        drop(conditions);
        check("accept a filter", code)?;
        Ok(Some(id))
    }
}

impl Engine for Wfp {
    fn change(&mut self, add: &[Filter], remove: &[u64]) -> Result<Vec<Option<u64>>, String> {
        self.transaction(|wfp| {
            let ids = add.iter().map(|f| wfp.add(f)).collect::<Result<_, _>>()?;
            for id in remove {
                // SAFETY: the handle is open.
                let code = unsafe { FwpmFilterDeleteById0(wfp.engine, *id) };
                if code != FWP_E_FILTER_NOT_FOUND.0 as u32 {
                    check("remove a filter", code)?;
                }
            }
            Ok(ids)
        })
    }

    fn reports_events(&mut self) -> Result<bool, String> {
        let mut value: *mut FWP_VALUE0 = null_mut();
        // SAFETY: only reads the setting. Windows allocates the value, which is freed below.
        check("answer", unsafe {
            FwpmEngineGetOption0(self.engine, FWPM_ENGINE_COLLECT_NET_EVENTS, &mut value)
        })?;
        // SAFETY: valid or null after success. The type says which member of the union is set.
        let on = unsafe { value.as_ref() }
            .is_some_and(|v| v.r#type == FWP_UINT32 && unsafe { v.Anonymous.uint32 } != 0);
        free(value);
        Ok(on)
    }
}

impl Drop for Wfp {
    fn drop(&mut self) {
        // SAFETY: both handles are open. Unsubscribing waits until a running callback has returned,
        // and there is none after it, so the context can go. If it fails, the context stays.
        unsafe {
            if let Some((events, context)) = self.events.take() {
                if FwpmNetEventUnsubscribe0(self.engine, events) == 0 {
                    drop(Box::from_raw(context));
                }
            }
            FwpmEngineClose0(self.engine);
        }
    }
}

fn name(feature: Feature) -> PCWSTR {
    match feature {
        Feature::VpnGuard => w!("Nettle: VPN guard"),
        Feature::Countries => w!("Nettle: blocked countries"),
        Feature::Ask => w!("Nettle: ask before connecting"),
    }
}

fn layer(layer: Layer) -> GUID {
    match layer {
        Layer::ConnectV4 => FWPM_LAYER_ALE_AUTH_CONNECT_V4,
        Layer::ConnectV6 => FWPM_LAYER_ALE_AUTH_CONNECT_V6,
        Layer::AcceptV4 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4,
        Layer::AcceptV6 => FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6,
    }
}

/// Frees what the platform allocated.
fn free<T>(memory: *mut T) {
    let mut memory: *mut c_void = memory.cast();
    if !memory.is_null() {
        // SAFETY: a pointer that a function of the platform gave, freed once. Sets it to null.
        unsafe { FwpmFreeMemory0(&mut memory) };
    }
}

/// What the rows point to. Never changed after a pointer to it was taken; moving a `Vec` does not
/// move its items.
enum Kept {
    Apps {
        _ids: Vec<Vec<u8>>,
        _blobs: Vec<FWP_BYTE_BLOB>,
    },
    Luid {
        _luid: Vec<u64>,
    },
    Ranges {
        _ranges: Vec<FWP_RANGE0>,
        _ends: Vec<FWP_BYTE_ARRAY16>,
    },
}

/// The conditions of one filter in the form of Windows.
struct Conditions {
    rows: Vec<FWPM_FILTER_CONDITION0>,
    _kept: Vec<Kept>,
}

impl Conditions {
    /// None if there is a condition that nothing fits. Without it the filter would fit too much.
    fn new(conditions: &[Condition]) -> Option<Self> {
        let (mut rows, mut kept) = (Vec::new(), Vec::new());
        for condition in conditions {
            let before = rows.len();
            // Rows with the same field in a row mean "one of them".
            let mut row = |field, match_type, r#type, value| {
                rows.push(FWPM_FILTER_CONDITION0 {
                    fieldKey: field,
                    matchType: match_type,
                    conditionValue: FWP_CONDITION_VALUE0 {
                        r#type,
                        Anonymous: value,
                    },
                })
            };
            let mut ports = |field, ports: &[u16]| {
                for port in ports {
                    row(
                        field,
                        FWP_MATCH_EQUAL,
                        FWP_UINT16,
                        FWP_CONDITION_VALUE0_0 { uint16: *port },
                    );
                }
            };
            match condition {
                Condition::Loopback => row(
                    FWPM_CONDITION_FLAGS,
                    FWP_MATCH_FLAGS_ALL_SET,
                    FWP_UINT32,
                    FWP_CONDITION_VALUE0_0 {
                        uint32: FWP_CONDITION_FLAG_IS_LOOPBACK,
                    },
                ),
                Condition::LocalPorts(list) => ports(FWPM_CONDITION_IP_LOCAL_PORT, list),
                Condition::RemotePorts(list) => ports(FWPM_CONDITION_IP_REMOTE_PORT, list),
                Condition::Protocols(list) => {
                    for protocol in list {
                        row(
                            FWPM_CONDITION_IP_PROTOCOL,
                            FWP_MATCH_EQUAL,
                            FWP_UINT8,
                            FWP_CONDITION_VALUE0_0 { uint8: *protocol },
                        );
                    }
                }
                Condition::Interface(luid) => {
                    let mut luid = vec![*luid];
                    row(
                        FWPM_CONDITION_IP_LOCAL_INTERFACE,
                        FWP_MATCH_EQUAL,
                        FWP_UINT64,
                        FWP_CONDITION_VALUE0_0 {
                            uint64: luid.as_mut_ptr(),
                        },
                    );
                    kept.push(Kept::Luid { _luid: luid });
                }
                Condition::Apps(apps) => {
                    let mut ids: Vec<Vec<u8>> = apps.iter().filter_map(|a| app_id(a)).collect();
                    let mut blobs: Vec<FWP_BYTE_BLOB> = ids
                        .iter_mut()
                        .map(|id| FWP_BYTE_BLOB {
                            size: id.len() as u32,
                            data: id.as_mut_ptr(),
                        })
                        .collect();
                    let first = blobs.as_mut_ptr();
                    for i in 0..blobs.len() {
                        row(
                            FWPM_CONDITION_ALE_APP_ID,
                            FWP_MATCH_EQUAL,
                            FWP_BYTE_BLOB_TYPE,
                            // SAFETY: `i` is inside the list.
                            FWP_CONDITION_VALUE0_0 {
                                byteBlob: unsafe { first.add(i) },
                            },
                        );
                    }
                    kept.push(Kept::Apps {
                        _ids: ids,
                        _blobs: blobs,
                    });
                }
                Condition::V4(list) => {
                    // Addresses are numbers here, not bytes in network order.
                    let value = |ip| FWP_VALUE0 {
                        r#type: FWP_UINT32,
                        Anonymous: FWP_VALUE0_0 { uint32: ip },
                    };
                    let ranges = list
                        .iter()
                        .map(|&(from, to)| FWP_RANGE0 {
                            valueLow: value(from),
                            valueHigh: value(to),
                        })
                        .collect();
                    kept.push(range_rows(ranges, Vec::new(), &mut row));
                }
                Condition::V6(list) => {
                    let mut ends: Vec<FWP_BYTE_ARRAY16> = list
                        .iter()
                        .flat_map(|&(from, to)| [from, to])
                        .map(|ip| FWP_BYTE_ARRAY16 {
                            byteArray16: ip.to_be_bytes(),
                        })
                        .collect();
                    let first = ends.as_mut_ptr();
                    let value = |i| FWP_VALUE0 {
                        r#type: FWP_BYTE_ARRAY16_TYPE,
                        // SAFETY: there are two ends for each range.
                        Anonymous: FWP_VALUE0_0 {
                            byteArray16: unsafe { first.add(i) },
                        },
                    };
                    let ranges = (0..list.len())
                        .map(|i| FWP_RANGE0 {
                            valueLow: value(2 * i),
                            valueHigh: value(2 * i + 1),
                        })
                        .collect();
                    kept.push(range_rows(ranges, ends, &mut row));
                }
            }
            if rows.len() == before {
                return None;
            }
        }
        Some(Self { rows, _kept: kept })
    }
}

fn range_rows(
    mut ranges: Vec<FWP_RANGE0>,
    ends: Vec<FWP_BYTE_ARRAY16>,
    row: &mut impl FnMut(GUID, FWP_MATCH_TYPE, FWP_DATA_TYPE, FWP_CONDITION_VALUE0_0),
) -> Kept {
    let first = ranges.as_mut_ptr();
    for i in 0..ranges.len() {
        row(
            FWPM_CONDITION_IP_REMOTE_ADDRESS,
            FWP_MATCH_RANGE,
            FWP_RANGE_TYPE,
            // SAFETY: `i` is inside the list.
            FWP_CONDITION_VALUE0_0 {
                rangeValue: unsafe { first.add(i) },
            },
        );
    }
    Kept::Ranges {
        _ranges: ranges,
        _ends: ends,
    }
}

/// How the platform names a program: the device path in lower case, with a zero at the end.
fn app_id(path: &str) -> Option<Vec<u8>> {
    let text = |path: &str| -> Vec<u8> {
        path.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    if path == SYSTEM {
        return Some(text(path));
    }
    let lower = path.to_lowercase();
    if lower.starts_with(r"\device\") {
        return Some(text(&lower));
    }
    let mut blob: *mut FWP_BYTE_BLOB = null_mut();
    // SAFETY: the name ends with a zero and outlives the call. Windows allocates the blob.
    let code = unsafe { FwpmGetAppIdFromFileName0(&HSTRING::from(path), &mut blob) };
    if code == 0 {
        // SAFETY: valid after success. The data is copied before it is freed.
        let id = unsafe { blob.as_ref() }
            .filter(|b| !b.data.is_null() && b.size > 0)
            .map(|b| unsafe { std::slice::from_raw_parts(b.data, b.size as usize) }.to_vec());
        free(blob);
        if id.is_some() {
            return id;
        }
    }
    // The file is not there now, but its filter should work when it comes back.
    pc::device_path(&lower).map(|p| text(&p.to_lowercase()))
}

/// Runs on a thread of Windows. Only copies, and never waits.
unsafe extern "system" fn on_event(context: *mut c_void, event: *const FWPM_NET_EVENT1) {
    // SAFETY: the context is the sender of `subscribe`, which is alive while a callback can run.
    // Windows keeps the event valid until this returns.
    let (sender, event) = unsafe {
        (
            context.cast_const().cast::<SyncSender<Message>>().as_ref(),
            event.as_ref(),
        )
    };
    let (Some(sender), Some(event)) = (sender, event) else {
        return;
    };
    // SAFETY: as above.
    if let Some(blocked) = unsafe { read_event(event) } {
        // If too many wait, this one is lost. The program will try again.
        let _ = sender.try_send(Message::Blocked(blocked));
    }
}

/// # Safety
/// The event and what it points to must be as Windows gives them.
unsafe fn read_event(event: &FWPM_NET_EVENT1) -> Option<Blocked> {
    if event.r#type != FWPM_NET_EVENT_TYPE_CLASSIFY_DROP {
        return None;
    }
    let header = &event.header;
    let needed = FWPM_NET_EVENT_FLAG_APP_ID_SET
        | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
        | FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
    if header.flags & needed != needed || header.appId.data.is_null() {
        return None;
    }
    // SAFETY: the type and the flags say which members are set, and the size is the one of the data.
    let (drop, remote, app) = unsafe {
        let remote = match header.ipVersion {
            FWP_IP_VERSION_V4 => IpAddr::V4(Ipv4Addr::from(header.Anonymous2.remoteAddrV4)),
            FWP_IP_VERSION_V6 => {
                IpAddr::V6(Ipv6Addr::from(header.Anonymous2.remoteAddrV6.byteArray16))
            }
            _ => return None,
        };
        let app = std::slice::from_raw_parts(header.appId.data, header.appId.size as usize);
        (event.Anonymous.classifyDrop.as_ref()?, remote, app)
    };
    let app: Vec<u16> = app
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|c| *c != 0)
        .collect();
    let has = |flag| header.flags & flag != 0;
    Some(Blocked {
        filter: drop.filterId,
        app: String::from_utf16_lossy(&app),
        remote,
        port: if has(FWPM_NET_EVENT_FLAG_REMOTE_PORT_SET) {
            header.remotePort
        } else {
            0
        },
        protocol: if has(FWPM_NET_EVENT_FLAG_IP_PROTOCOL_SET) {
            header.ipProtocol
        } else {
            0
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    // Nothing here opens the platform or calls one of its functions.

    #[test]
    fn conditions_point_to_what_they_mean() {
        let v6 = (0x2001_0db8u128 << 96, u128::MAX);
        let made = Conditions::new(&[
            Condition::Apps(vec![r"\Device\HarddiskVolume3\Ä.exe".into(), SYSTEM.into()]),
            Condition::Protocols(vec![6, 17]),
            Condition::Interface(42),
            Condition::V4(Arc::new([(0x0102_0304, 0x0102_0305), (7, 8)])),
            Condition::V6(Arc::new([v6])),
        ])
        .unwrap();
        // The pointers must survive that the owner moves.
        let made = Box::new(made);
        let rows = &made.rows;
        let fields: Vec<GUID> = rows.iter().map(|r| r.fieldKey).collect();
        assert_eq!(
            fields,
            [
                FWPM_CONDITION_ALE_APP_ID,
                FWPM_CONDITION_ALE_APP_ID,
                FWPM_CONDITION_IP_PROTOCOL,
                FWPM_CONDITION_IP_PROTOCOL,
                FWPM_CONDITION_IP_LOCAL_INTERFACE,
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
                FWPM_CONDITION_IP_REMOTE_ADDRESS,
            ]
        );
        // SAFETY: the types were set together with these members.
        unsafe {
            let blob = &*rows[0].conditionValue.Anonymous.byteBlob;
            let id = std::slice::from_raw_parts(blob.data, blob.size as usize);
            let expected: Vec<u8> = "\\device\\harddiskvolume3\\ä.exe\0"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect();
            assert_eq!(id, expected);
            assert_eq!((*rows[1].conditionValue.Anonymous.byteBlob).size, 14);
            assert_eq!(rows[3].conditionValue.Anonymous.uint8, 17);
            assert_eq!(*rows[4].conditionValue.Anonymous.uint64, 42);
            let range = &*rows[5].conditionValue.Anonymous.rangeValue;
            assert_eq!(
                (
                    range.valueLow.Anonymous.uint32,
                    range.valueHigh.Anonymous.uint32
                ),
                (0x0102_0304, 0x0102_0305)
            );
            let range = &*rows[7].conditionValue.Anonymous.rangeValue;
            assert_eq!(
                (*range.valueLow.Anonymous.byteArray16).byteArray16,
                v6.0.to_be_bytes()
            );
            assert_eq!(
                (*range.valueHigh.Anonymous.byteArray16).byteArray16,
                [0xff; 16]
            );
        }
        // A condition without a value would let the filter fit everything.
        assert!(
            Conditions::new(&[Condition::Protocols(vec![6]), Condition::Apps(vec![])]).is_none()
        );
        assert!(Conditions::new(&[]).unwrap().rows.is_empty());
    }

    #[test]
    fn an_event_is_read_only_where_it_says_so() {
        let mut app: Vec<u8> = "\\device\\x\\a.exe\0"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let mut drop = FWPM_NET_EVENT_CLASSIFY_DROP1 {
            filterId: 9,
            ..Default::default()
        };
        let mut event = FWPM_NET_EVENT1 {
            r#type: FWPM_NET_EVENT_TYPE_CLASSIFY_DROP,
            ..Default::default()
        };
        event.Anonymous.classifyDrop = &mut drop;
        event.header.appId = FWP_BYTE_BLOB {
            size: app.len() as u32,
            data: app.as_mut_ptr(),
        };
        event.header.ipVersion = FWP_IP_VERSION_V4;
        event.header.Anonymous2.remoteAddrV4 = 0x0102_0304;
        event.header.remotePort = 443;
        let flags = FWPM_NET_EVENT_FLAG_APP_ID_SET
            | FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET
            | FWPM_NET_EVENT_FLAG_IP_VERSION_SET;
        event.header.flags = flags;
        // SAFETY: everything the event points to is alive.
        let read = |event: &FWPM_NET_EVENT1| unsafe { read_event(event) };
        let expected = Blocked {
            filter: 9,
            app: r"\device\x\a.exe".into(),
            remote: "1.2.3.4".parse().unwrap(),
            port: 0,
            protocol: 0,
        };
        assert_eq!(read(&event), Some(expected));
        event.header.flags = flags & !FWPM_NET_EVENT_FLAG_REMOTE_ADDR_SET;
        assert_eq!(read(&event), None);
        event.header.flags = flags;
        event.Anonymous.classifyDrop = null_mut();
        assert_eq!(read(&event), None);
        event.r#type = FWPM_NET_EVENT_TYPE(0);
        assert_eq!(read(&event), None);
    }
}
