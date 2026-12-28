// SPDX-License-Identifier: GPL-3.0-or-later

//! Offline GeoIP (country) and ASN lookups using DB-IP Lite MMDB databases (CC BY 4.0).
//!
//! Attribution: IP Geolocation by DB-IP (https://db-ip.com), CC BY 4.0.

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use flate2::read::GzDecoder;
use maxminddb::{geoip2, Mmap, PathElement, Reader};
use serde::Serialize;

pub const CITY_DB_FILENAME: &str = "dbip-city-lite.mmdb";
pub const ASN_DB_FILENAME: &str = "dbip-asn-lite.mmdb";
pub const GEOIP_ATTRIBUTION: &str = "DB-IP Lite (CC BY 4.0) — https://db-ip.com";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GeoIpInfo {
    pub country_code: Option<String>,
    pub country_name: Option<String>,
    pub asn: Option<u32>,
    pub asn_org: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct GeoIpStatus {
    pub city_db_date: Option<u64>,
    pub asn_db_date: Option<u64>,
    pub source: &'static str,
}

pub fn default_geo_dir() -> PathBuf {
    let program_data = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    program_data.join("Nettle").join("geo")
}

pub struct GeoIpReader {
    city: Option<Reader<Mmap>>,
    asn: Option<Reader<Mmap>>,
}

impl GeoIpReader {
    pub fn empty() -> Self {
        Self {
            city: None,
            asn: None,
        }
    }

    pub fn open_dir(dir: &Path) -> Self {
        // SAFETY: MMDB files are only replaced via atomic temp-file swap when reloading.
        let city = unsafe { Reader::open_mmap(dir.join(CITY_DB_FILENAME)) }.ok();
        let asn = unsafe { Reader::open_mmap(dir.join(ASN_DB_FILENAME)) }.ok();
        Self { city, asn }
    }

    pub fn reload(&mut self, dir: &Path) {
        self.city = None;
        self.asn = None;
        // SAFETY: MMDB files are only replaced via atomic temp-file swap when reloading.
        self.city = unsafe { Reader::open_mmap(dir.join(CITY_DB_FILENAME)) }.ok();
        self.asn = unsafe { Reader::open_mmap(dir.join(ASN_DB_FILENAME)) }.ok();
    }

    pub fn lookup(&self, ip: IpAddr) -> GeoIpInfo {
        let mut info = GeoIpInfo::default();

        if let Some(reader) = &self.city {
            if let Ok(res) = reader.lookup(ip) {
                if let Ok(Some(city)) = res.decode::<geoip2::City>() {
                    info.country_code = city.country.iso_code.map(str::to_string);
                    info.country_name = city.country.names.english.map(str::to_string);
                }
            }
        }

        if let Some(reader) = &self.asn {
            if let Ok(res) = reader.lookup(ip) {
                if let Ok(Some(asn)) = res.decode::<geoip2::Asn>() {
                    info.asn = asn.autonomous_system_number;
                    info.asn_org = asn.autonomous_system_organization.map(str::to_string);
                }
            }
        }

        info
    }

    pub fn status(&self) -> GeoIpStatus {
        GeoIpStatus {
            city_db_date: self.city.as_ref().map(|r| r.metadata().build_epoch),
            asn_db_date: self.asn.as_ref().map(|r| r.metadata().build_epoch),
            source: GEOIP_ATTRIBUTION,
        }
    }
}

/// All addresses of some countries, first and last of each range. Sorted, and ranges that touch are one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CountryRanges {
    pub v4: Vec<(u32, u32)>,
    pub v6: Vec<(u128, u128)>,
    /// Of the database they come from.
    pub date: i64,
}

/// Reads the whole database, which takes a second or so. An address without a country is in no range.
/// `codes` are in upper case.
pub fn country_ranges(dir: &Path, codes: &[String]) -> Result<CountryRanges, String> {
    let fail = |e: maxminddb::MaxMindDbError| format!("The country data could not be read: {e}");
    // SAFETY: MMDB files are only replaced via atomic temp-file swap when reloading.
    let reader = unsafe { Reader::open_mmap(dir.join(CITY_DB_FILENAME)) }.map_err(fail)?;
    let mut ranges = CountryRanges { date: reader.metadata().build_epoch as i64, ..Default::default() };
    let path = [PathElement::Key("country"), PathElement::Key("iso_code")];
    // Many networks share a record.
    let mut wanted: HashMap<usize, bool> = HashMap::new();
    for found in reader.networks(Default::default()).map_err(fail)? {
        let found = found.map_err(fail)?;
        let Some(record) = found.offset() else { continue };
        let is_wanted = match wanted.get(&record) {
            Some(known) => *known,
            None => {
                let code: Option<&str> = found.decode_path(&path).map_err(fail)?;
                let is_wanted = code.is_some_and(|c| codes.iter().any(|w| w == c));
                wanted.insert(record, is_wanted);
                is_wanted
            }
        };
        if !is_wanted {
            continue;
        }
        let network = found.network().map_err(fail)?;
        match network.network() {
            IpAddr::V4(ip) => {
                let first = u32::from(ip);
                let size = u32::MAX.checked_shr(network.prefix().into()).unwrap_or(0);
                extend(&mut ranges.v4, first, first | size, |end| end.checked_add(1));
            }
            IpAddr::V6(ip) => {
                let first = u128::from(ip);
                let size = u128::MAX.checked_shr(network.prefix().into()).unwrap_or(0);
                extend(&mut ranges.v6, first, first | size, |end| end.checked_add(1));
            }
        }
    }
    Ok(ranges)
}

/// The networks of the database come in order and do not overlap.
fn extend<T: Copy + PartialEq>(ranges: &mut Vec<(T, T)>, first: T, last: T, next: impl Fn(T) -> Option<T>) {
    match ranges.last_mut() {
        Some((_, end)) if next(*end) == Some(first) => *end = last,
        _ => ranges.push((first, last)),
    }
}

/// Verifies `mmdb_bytes` as a valid MaxMind DB and atomically swaps it into `dest_path`.
/// Leaves any existing `dest_path` untouched and cleans up `.tmp` on failure.
pub fn install_mmdb_bytes_atomic(dest_path: &Path, mmdb_bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest_path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create {}: {e}", parent.display()))?;
    }

    let tmp_path = dest_path.with_extension("mmdb.tmp");
    if let Err(err) = std::fs::write(&tmp_path, mmdb_bytes) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Failed to write {}: {err}", tmp_path.display()));
    }

    if let Err(err) = Reader::open_readfile(&tmp_path) {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(format!("Downloaded MMDB failed verification: {err}"));
    }

    // On Windows, std::fs::rename replaces an existing file on modern NTFS,
    // but remove-if-exists fallback ensures compatibility across filesystems.
    if let Err(err) = std::fs::rename(&tmp_path, dest_path) {
        if dest_path.exists() {
            let _ = std::fs::remove_file(dest_path);
            if let Err(err2) = std::fs::rename(&tmp_path, dest_path) {
                let _ = std::fs::remove_file(&tmp_path);
                return Err(format!("Failed to swap {}: {err2}", dest_path.display()));
            }
        } else {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(format!("Failed to swap {}: {err}", dest_path.display()));
        }
    }

    Ok(())
}

/// Returns `(year, month)` for a UTC unix timestamp using Howard Hinnant's civil-from-days algorithm.
pub fn utc_year_month(utc_secs: i64) -> (i64, u32) {
    let z = utc_secs.div_euclid(86400) + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u32)
}

pub fn download_dbip_databases(dir: &Path, now_utc: i64) -> Result<(), String> {
    let (year, month) = utc_year_month(now_utc);
    let (prev_year, prev_month) = if month == 1 {
        (year - 1, 12)
    } else {
        (year, month - 1)
    };

    let client = reqwest::blocking::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .build()
        .map_err(|e| format!("Failed to build HTTP client: {e}"))?;

    for (prefix, dest_name) in [
        ("dbip-city-lite", CITY_DB_FILENAME),
        ("dbip-asn-lite", ASN_DB_FILENAME),
    ] {
        let primary_url =
            format!("https://download.db-ip.com/free/{prefix}-{year:04}-{month:02}.mmdb.gz");
        let fallback_url = format!(
            "https://download.db-ip.com/free/{prefix}-{prev_year:04}-{prev_month:02}.mmdb.gz"
        );

        let gz_bytes = download_bytes(&client, &primary_url)
            .or_else(|_| download_bytes(&client, &fallback_url))?;

        let mut decoder = GzDecoder::new(&gz_bytes[..]);
        let mut mmdb_bytes = Vec::new();
        decoder
            .read_to_end(&mut mmdb_bytes)
            .map_err(|e| format!("Failed to decompress {prefix}: {e}"))?;

        install_mmdb_bytes_atomic(&dir.join(dest_name), &mmdb_bytes)?;
    }

    Ok(())
}

fn download_bytes(client: &reqwest::blocking::Client, url: &str) -> Result<Vec<u8>, String> {
    let resp = client
        .get(url)
        .send()
        .map_err(|e| format!("GET {url} failed: {e}"))?;
    if !resp.status().is_success() {
        return Err(format!("GET {url} returned HTTP {}", resp.status()));
    }
    resp.bytes()
        .map(|b| b.to_vec())
        .map_err(|e| format!("Failed reading {url} body: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    /// Builds a minimal valid MaxMind DB v2.0 (IPv4) containing `{"country":{"iso_code":"US","names":{"en":"United States"}}}` for all IPs.
    fn build_minimal_city_mmdb() -> Vec<u8> {
        let mut data = Vec::new();
        // Data section offset 0: map of 1 pair {"country": map of 2 pairs {"iso_code": "US", "names": {"en": "United States"}}}
        // Type 7 = Map (0b111 << 5 = 0xe0), size 1 -> 0xe1
        data.push(0xe1);
        // Key "country" (UTF-8 string type 2 -> 0x40 | 7 = 0x47)
        data.push(0x47);
        data.extend_from_slice(b"country");
        // Map of 2 pairs -> 0xe2
        data.push(0xe2);
        // Key "iso_code" (len 8) -> 0x48
        data.push(0x48);
        data.extend_from_slice(b"iso_code");
        // Value "US" (len 2) -> 0x42
        data.push(0x42);
        data.extend_from_slice(b"US");
        // Key "names" (len 5) -> 0x45
        data.push(0x45);
        data.extend_from_slice(b"names");
        // Map of 1 pair -> 0xe1
        data.push(0xe1);
        // Key "en" (len 2) -> 0x42
        data.push(0x42);
        data.extend_from_slice(b"en");
        // Value "United States" (len 13) -> 0x4d
        data.push(0x4d);
        data.extend_from_slice(b"United States");

        // 1 node (6 bytes for 24-bit records): both left & right point to data offset 0 => node_count + 16 + 0 = 17 (0x000011)
        let mut mmdb = Vec::new();
        // Node 0: left = 17, right = 17
        mmdb.extend_from_slice(&[0x00, 0x00, 17, 0x00, 0x00, 17]);
        // 16-byte null separator
        mmdb.extend_from_slice(&[0u8; 16]);
        // Data section
        mmdb.extend_from_slice(&data);
        // Metadata marker
        mmdb.extend_from_slice(b"\xab\xcd\xefMaxMind.com");

        // Metadata map (9 keys)
        mmdb.push(0xe9);
        // 1. node_count: 1 (uint32 type 6 -> 0xc1, 1)
        mmdb.push(0x4a);
        mmdb.extend_from_slice(b"node_count");
        mmdb.extend_from_slice(&[0xc1, 0x01]);
        // 2. record_size: 24 (uint16 type 5 -> 0xa1, 24)
        mmdb.push(0x4b);
        mmdb.extend_from_slice(b"record_size");
        mmdb.extend_from_slice(&[0xa1, 24]);
        // 3. ip_version: 4
        mmdb.push(0x4a);
        mmdb.extend_from_slice(b"ip_version");
        mmdb.extend_from_slice(&[0xa1, 4]);
        // 4. database_type: "DBIP-City-Lite"
        mmdb.push(0x4d);
        mmdb.extend_from_slice(b"database_type");
        mmdb.push(0x4e);
        mmdb.extend_from_slice(b"DBIP-City-Lite");
        // 5. languages: ["en"]
        mmdb.push(0x49);
        mmdb.extend_from_slice(b"languages");
        // Array type (extended type 4 -> 0x01, 0x04) of size 1
        mmdb.extend_from_slice(&[0x01, 0x04, 0x42, b'e', b'n']);
        // 6. binary_format_major_version: 2
        mmdb.push(0x5b);
        mmdb.extend_from_slice(b"binary_format_major_version");
        mmdb.extend_from_slice(&[0xa1, 2]);
        // 7. binary_format_minor_version: 0
        mmdb.push(0x5b);
        mmdb.extend_from_slice(b"binary_format_minor_version");
        mmdb.push(0xa0);
        // 8. build_epoch: 1 (uint64 = extended type 9 -> control 0x01, ext 0x02, payload 0x01)
        mmdb.push(0x4b);
        mmdb.extend_from_slice(b"build_epoch");
        mmdb.extend_from_slice(&[0x01, 0x02, 0x01]);
        // 9. description: {"en": "Test"}
        mmdb.push(0x4b);
        mmdb.extend_from_slice(b"description");
        mmdb.extend_from_slice(&[0xe1, 0x42, b'e', b'n', 0x44, b'T', b'e', b's', b't']);

        mmdb
    }

    /// A database with these networks. A code of `None` is a record without a country.
    fn build_mmdb(networks: &[(&str, Option<&str>)]) -> Vec<u8> {
        #[derive(Clone, Copy)]
        enum Slot {
            Empty,
            Node(usize),
            Record(usize),
        }
        let (mut nodes, mut data) = (vec![[Slot::Empty; 2]], Vec::new());
        for (network, code) in networks {
            let (ip, prefix) = network.split_once('/').unwrap();
            let mut prefix: usize = prefix.parse().unwrap();
            let bits = match ip.parse().unwrap() {
                IpAddr::V4(ip) => {
                    prefix += 96;
                    u128::from(u32::from(ip))
                }
                IpAddr::V6(ip) => u128::from(ip),
            };
            let record = data.len();
            match code {
                Some(code) => {
                    data.extend_from_slice(b"\xe1\x47country\xe1\x48iso_code\x42");
                    data.extend_from_slice(code.as_bytes());
                }
                None => data.extend_from_slice(b"\xe1\x44city\xe0"),
            }
            let mut node = 0;
            for depth in 0..prefix {
                let side = (bits >> (127 - depth) & 1) as usize;
                if depth + 1 == prefix {
                    nodes[node][side] = Slot::Record(record);
                } else if let Slot::Node(next) = nodes[node][side] {
                    node = next;
                } else {
                    nodes.push([Slot::Empty; 2]);
                    let next = nodes.len() - 1;
                    nodes[node][side] = Slot::Node(next);
                    node = next;
                }
            }
        }
        let count = nodes.len();
        let mut mmdb = Vec::new();
        for slot in nodes.iter().flatten() {
            let value = match slot {
                Slot::Empty => count,
                Slot::Node(node) => *node,
                Slot::Record(at) => count + 16 + at,
            };
            mmdb.extend_from_slice(&(value as u32).to_be_bytes());
        }
        mmdb.extend_from_slice(&[0; 16]);
        mmdb.extend_from_slice(&data);
        mmdb.extend_from_slice(b"\xab\xcd\xefMaxMind.com\xe9\x4anode_count\xc4");
        mmdb.extend_from_slice(&(count as u32).to_be_bytes());
        mmdb.extend_from_slice(b"\x4brecord_size\xa1\x20\x4aip_version\xa1\x06\x4ddatabase_type\x44Test\x49languages\x01\x04\x42en");
        mmdb.extend_from_slice(b"\x5bbinary_format_major_version\xa1\x02\x5bbinary_format_minor_version\xa0");
        mmdb.extend_from_slice(b"\x4bbuild_epoch\x01\x02\x07\x4bdescription\xe1\x42en\x44Test");
        mmdb
    }

    #[test]
    fn country_ranges_are_merged_and_leave_out_what_is_not_known() {
        let dir = std::env::temp_dir().join(format!("nettle_ranges_{}", std::process::id()));
        let database = build_mmdb(&[
            ("1.0.0.0/24", Some("CN")),
            ("1.0.1.0/24", Some("CN")),
            ("1.0.2.0/23", Some("RU")),
            ("1.0.4.0/24", Some("US")),
            ("1.0.5.0/24", None),
            ("9.9.9.9/32", Some("RU")),
            ("223.0.0.0/8", Some("CN")),
            ("2001:db8::/33", Some("RU")),
            ("2001:db8:8000::/33", Some("CN")),
            ("2a00::/12", Some("US")),
        ]);
        install_mmdb_bytes_atomic(&dir.join(CITY_DB_FILENAME), &database).unwrap();
        let ip = |text: &str| u32::from(text.parse::<Ipv4Addr>().unwrap());
        let ranges = |codes: &[&str]| country_ranges(&dir, &codes.iter().map(|c| c.to_string()).collect::<Vec<_>>()).unwrap();
        let both = ranges(&["CN", "RU"]);
        assert_eq!(both.date, 7);
        assert_eq!(both.v4, [(ip("1.0.0.0"), ip("1.0.3.255")), (ip("9.9.9.9"), ip("9.9.9.9")), (ip("223.0.0.0"), ip("223.255.255.255"))]);
        let v6 = 0x2001_0db8 << 96;
        assert_eq!(both.v6, [(v6, v6 | u128::MAX >> 32)]);
        assert_eq!(ranges(&["RU"]).v4, [(ip("1.0.2.0"), ip("1.0.3.255")), (ip("9.9.9.9"), ip("9.9.9.9"))]);
        assert_eq!(ranges(&["DE"]).v4, []);
        assert!(country_ranges(&dir.join("missing"), &[]).is_err());
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn no_database_present_returns_empty_without_error() {
        let reader = GeoIpReader::empty();
        let info = reader.lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(info, GeoIpInfo::default());
        assert!(reader.status().city_db_date.is_none());
    }

    #[test]
    fn fixture_mmdb_lookup_and_atomic_swap_failure_preserves_existing() {
        let dir = std::env::temp_dir().join(format!("nettle_geo_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let city_path = dir.join(CITY_DB_FILENAME);

        let valid_mmdb = build_minimal_city_mmdb();
        install_mmdb_bytes_atomic(&city_path, &valid_mmdb).unwrap();

        let reader = GeoIpReader::open_dir(&dir);
        let info = reader.lookup(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)));
        assert_eq!(info.country_code.as_deref(), Some("US"));
        assert_eq!(info.country_name.as_deref(), Some("United States"));

        // Corrupt bytes must fail verification and leave existing valid DB intact.
        let err = install_mmdb_bytes_atomic(&city_path, b"not-a-valid-mmdb").unwrap_err();
        assert!(err.contains("verification"));
        assert!(!city_path.with_extension("mmdb.tmp").exists());
        assert_eq!(std::fs::read(&city_path).unwrap(), valid_mmdb);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
