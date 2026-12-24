// SPDX-License-Identifier: GPL-3.0-or-later

//! Names that Windows still has in its DNS cache, for lookups made before Nettle was running.
//!
//! Read through WMI (`MSFT_DNSClientCache`, the class behind `Get-DnsClientCache`). It is documented
//! and only lists the cache, so it never sends a DNS question. The other way, `DnsGetCacheDataTable`,
//! is not documented, and a change of its layout could crash the service.

use std::time::{Duration, Instant};

use windows::core::{w, BSTR, PCWSTR, VARIANT};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoSetProxyBlanket, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_MULTITHREADED, EOAC_NONE, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Rpc::{RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE};
use windows::Win32::System::Wmi::{
    IWbemClassObject, IWbemLocator, WbemLocator, WBEM_FLAG_CONNECT_USE_MAX_WAIT,
    WBEM_FLAG_FORWARD_ONLY, WBEM_FLAG_RETURN_IMMEDIATELY,
};

use crate::dns::{DnsAnswerEvent, MAX_DNS_TTL_SECS};

pub const MAX_CACHED_ANSWERS: usize = 4_096;
const READ_TIMEOUT: Duration = Duration::from_secs(10);

struct ComGuard;
impl Drop for ComGuard {
    fn drop(&mut self) {
        unsafe { CoUninitialize() };
    }
}

/// Reads the cached addresses (A and AAAA) with the name that was asked for, not the CNAME behind it.
/// Fails if this takes too long. Blocks, so call it from a thread of its own.
pub fn read_dns_cache(now: i64) -> Result<Vec<DnsAnswerEvent>, String> {
    let deadline = Instant::now() + READ_TIMEOUT;
    // Windows keeps an answer for one day at most. A longer time means a line of the hosts file,
    // which is in the cache even if no app asked for it.
    let query = format!(
        "SELECT Entry, Data FROM MSFT_DNSClientCache
         WHERE Status = 0 AND (Type = 1 OR Type = 28) AND TimeToLive <= {MAX_DNS_TTL_SECS}"
    );
    let failed = |step: &str, err: windows::core::Error| format!("{step} failed: {err}");
    let none = BSTR::new();

    unsafe {
        CoInitializeEx(None, COINIT_MULTITHREADED)
            .ok()
            .map_err(|e| failed("CoInitializeEx", e))?;
        let _com = ComGuard;
        let locator: IWbemLocator = CoCreateInstance(&WbemLocator, None, CLSCTX_INPROC_SERVER)
            .map_err(|e| failed("Opening WMI", e))?;
        let services = locator
            .ConnectServer(
                &BSTR::from(r"root\StandardCimv2"), &none, &none, &none,
                WBEM_FLAG_CONNECT_USE_MAX_WAIT.0, &none, None,
            )
            .map_err(|e| failed("Connecting to WMI", e))?;
        CoSetProxyBlanket(
            &services, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE, PCWSTR::null(),
            RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE, None, EOAC_NONE,
        )
        .map_err(|e| failed("CoSetProxyBlanket", e))?;
        let rows = services
            .ExecQuery(
                &BSTR::from("WQL"), &BSTR::from(query),
                WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY, None,
            )
            .map_err(|e| failed("Reading the DNS cache", e))?;

        let mut answers = Vec::new();
        while answers.len() < MAX_CACHED_ANSWERS {
            let left = deadline.saturating_duration_since(Instant::now()).as_millis() as i32;
            if left == 0 {
                return Err("Reading the DNS cache took too long".to_string());
            }
            let mut row = [None];
            let mut count = 0;
            rows.Next(left, &mut row, &mut count)
                .ok()
                .map_err(|e| failed("Reading the DNS cache", e))?;
            let Some(row) = row[0].take() else {
                if Instant::now() >= deadline {
                    continue;
                }
                break;
            };
            if let (Some(query_name), Some(query_results)) = (text(&row, w!("Entry")), text(&row, w!("Data"))) {
                answers.push(DnsAnswerEvent {
                    pid: 0,
                    query_name,
                    query_results,
                    timestamp: now,
                    ttl_secs: None,
                });
            }
        }
        Ok(answers)
    }
}

unsafe fn text(row: &IWbemClassObject, field: PCWSTR) -> Option<String> {
    let mut value = VARIANT::new();
    row.Get(field, 0, &mut value, None, None).ok()?;
    Some(BSTR::try_from(&value).ok()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::DnsMap;

    /// Uses the real cache of this computer: `cargo test -p nettle-core dns_cache -- --ignored`.
    #[test]
    #[ignore]
    fn reads_the_cache_of_this_computer() {
        let started = Instant::now();
        let answers = read_dns_cache(1_000).unwrap();
        let mut map = DnsMap::new();
        for answer in &answers {
            assert!(!answer.query_name.is_empty());
            map.record_answer(answer);
        }
        let named = map.take_new_names(1_000).len();
        println!("{} answers, {} addresses, {named} named, {:?}", answers.len(), map.len(), started.elapsed());
        assert!(answers.len() <= MAX_CACHED_ANSWERS);
        assert!(named <= map.len());
    }
}
