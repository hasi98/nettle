// SPDX-License-Identifier: GPL-3.0-or-later

//! Blocked countries: the settings, and the list of addresses for the kernel.

use std::collections::{BTreeMap, HashSet};

use nettle_core::geoip::CountryRanges;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use super::check_paths;
use crate::shield::Prefix;

const MAX_CODES: usize = 250;
/// ISO 3166, and XK for Kosovo, which has no official code.
const CODES: &str = "AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS \
    BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI \
    FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR \
    IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM \
    MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT \
    PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM \
    TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS XK YE YT ZA ZM ZW";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub enabled: bool,
    pub codes: Vec<String>,
    pub except_apps: Vec<String>,
}

impl Settings {
    /// Codes in upper case, and everything once.
    pub fn tidy(mut self) -> Self {
        self.codes.iter_mut().for_each(|code| *code = code.trim().to_ascii_uppercase());
        self.codes.sort();
        self.codes.dedup();
        let mut seen = HashSet::new();
        self.except_apps.retain(|app| seen.insert(app.clone()));
        self
    }

    pub fn check(&self) -> Result<(), String> {
        if self.codes.len() > MAX_CODES {
            return Err(format!("Choose at most {MAX_CODES} countries."));
        }
        if let Some(code) = self.codes.iter().find(|code| !CODES.split(' ').any(|known| known == *code)) {
            let hint = if code == "UK" { " The United Kingdom is GB." } else { " Use two letters, for example DE." };
            return Err(format!("\"{code}\" is not the code of a country.{hint}"));
        }
        if self.enabled && self.codes.is_empty() {
            return Err("Choose at least one country.".into());
        }
        check_paths(&self.except_apps)
    }
}

/// The smallest list of prefixes for these addresses.
pub fn prefixes(ranges: &CountryRanges) -> Vec<Prefix> {
    const MAPPED: u128 = 0xffff << 32;
    let mut list = Vec::new();
    for (first, last) in &ranges.v4 {
        split(MAPPED | u128::from(*first), MAPPED | u128::from(*last), &mut list);
    }
    for (first, last) in &ranges.v6 {
        split(*first, *last, &mut list);
    }
    list
}

fn split(mut first: u128, last: u128, list: &mut Vec<Prefix>) {
    while first <= last {
        // The largest block that starts here and does not go too far.
        let mut free = first.trailing_zeros();
        while free > 0 && u128::MAX.checked_shr(128 - free).unwrap_or(0) > last - first {
            free -= 1;
        }
        let rest = u128::MAX.checked_shr(128 - free).unwrap_or(0);
        list.push(Prefix { address: first.to_be_bytes(), bits: (128 - free) as u8 });
        let Some(next) = (first | rest).checked_add(1) else { return };
        first = next;
    }
}

struct Blocked {
    count: u64,
    last_app: String,
    last_time: i64,
}

/// What was refused since midnight, by country.
#[derive(Default)]
pub struct Today {
    midnight: i64,
    countries: BTreeMap<String, Blocked>,
}

impl Today {
    pub fn add(&mut self, code: String, app: String, now: i64, midnight: i64) {
        self.start(midnight);
        let blocked = self.countries.entry(code).or_insert(Blocked { count: 0, last_app: String::new(), last_time: 0 });
        *blocked = Blocked { count: blocked.count + 1, last_app: app, last_time: now };
    }

    fn start(&mut self, midnight: i64) {
        if self.midnight != midnight {
            *self = Self { midnight, ..Self::default() };
        }
    }

    /// The most refused country first.
    pub fn list(&mut self, midnight: i64) -> Vec<Value> {
        self.start(midnight);
        let mut list: Vec<_> = self.countries.iter().collect();
        list.sort_by_key(|(_, blocked)| std::cmp::Reverse(blocked.count));
        list.into_iter()
            .map(|(code, b)| json!({ "code": code, "count": b.count, "last_app": b.last_app, "last_time": b.last_time }))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv6Addr};

    use super::*;

    fn shown(ranges: &CountryRanges) -> Vec<String> {
        let show = |p: Prefix| match Ipv6Addr::from(p.address).to_canonical() {
            IpAddr::V4(ip) => format!("{ip}/{}", p.bits - 96),
            ip => format!("{ip}/{}", p.bits),
        };
        prefixes(ranges).into_iter().map(show).collect()
    }

    #[test]
    fn ranges_become_the_fewest_prefixes() {
        let ip = |text: &str| u32::from(text.parse::<std::net::Ipv4Addr>().unwrap());
        let v4 = vec![(ip("1.0.0.0"), ip("1.0.3.255")), (ip("9.9.9.9"), ip("9.9.9.12")), (ip("240.0.0.0"), u32::MAX)];
        let ranges = CountryRanges { v4, v6: vec![(0x2a00 << 112, (0x2a01 << 112) - 1)], date: 0 };
        let expected = ["1.0.0.0/22", "9.9.9.9/32", "9.9.9.10/31", "9.9.9.12/32", "240.0.0.0/4", "2a00::/16"];
        assert_eq!(shown(&ranges), expected);
        let all = CountryRanges { v4: vec![(0, u32::MAX)], v6: vec![(0, u128::MAX)], date: 0 };
        assert_eq!(shown(&all), ["0.0.0.0/0", "::/0"]);
        let end = CountryRanges { v6: vec![(u128::MAX - 2, u128::MAX)], ..CountryRanges::default() };
        assert_eq!(prefixes(&end).iter().map(|p| p.bits).collect::<Vec<_>>(), [128, 127]);
    }

    #[test]
    fn a_typing_mistake_is_not_a_country() {
        let settings = |codes: &[&str]| {
            let codes = codes.iter().map(|c| c.to_string()).collect();
            Settings { enabled: true, codes, except_apps: Vec::new() }.tidy()
        };
        assert_eq!(settings(&["ru", " CN", "RU"]).codes, ["CN", "RU"]);
        assert!(settings(&["ru", "cn", "XK"]).check().is_ok());
        assert!(settings(&["uk"]).check().unwrap_err().contains("GB"));
        for bad in [&["ZZ"][..], &["C"], &["CN RU"], &[""], &[]] {
            assert!(settings(bad).check().is_err(), "{bad:?}");
        }
        assert_eq!(CODES.split(' ').count(), MAX_CODES);
        let all: Vec<&str> = CODES.split(' ').collect();
        assert!(settings(&all).check().is_ok());
    }

    #[test]
    fn counts_until_midnight() {
        let mut today = Today::default();
        for (code, app, now) in [("CN", "a", 11), ("RU", "b", 12), ("RU", "c", 13)] {
            today.add(code.into(), app.into(), now, 10);
        }
        let list = today.list(10);
        assert_eq!(list[0], json!({ "code": "RU", "count": 2, "last_app": "c", "last_time": 13 }));
        assert_eq!((list.len(), today.list(20).len()), (2, 0));
    }
}
