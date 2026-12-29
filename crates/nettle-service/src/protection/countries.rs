// SPDX-License-Identifier: GPL-3.0-or-later
//! Blocked countries: what the user set, and what was blocked today.
use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::filters::CountryBlocks;
use super::{check_programs, Saved, Settings};
use crate::auto_rules::{file_name, tidy_path};

const MAX_COUNTRIES: usize = 250;
pub const NO_DATA: &str = "Nettle has no country data yet. Turn on \"Automatic monthly GeoIP database updates\" in Settings and wait for the download.";

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CountrySettings {
    pub enabled: bool,
    pub codes: Vec<String>,
    pub except_apps: Vec<String>,
}

impl CountrySettings {
    /// Capital letters, and nothing twice.
    pub fn tidy(mut self) -> Self {
        let mut codes: Vec<String> = Vec::new();
        for code in self.codes {
            let code = code.trim().to_ascii_uppercase();
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        self.codes = codes;
        self.except_apps = tidy_programs(self.except_apps);
        self
    }
}

pub fn tidy_programs(programs: Vec<String>) -> Vec<String> {
    let mut tidy: Vec<String> = Vec::new();
    for path in programs.iter().map(|p| tidy_path(p)) {
        if !tidy.iter().any(|p| p.to_lowercase() == path.to_lowercase()) {
            tidy.push(path);
        }
    }
    tidy
}

impl Settings for CountrySettings {
    const FILE: &'static str = "countries.json";
    const WHAT: &'static str = "blocked countries";
    fn check(&self) -> Result<(), String> {
        if self.codes.len() > MAX_COUNTRIES {
            return Err(format!("Choose at most {MAX_COUNTRIES} countries."));
        }
        let is_code = |c: &String| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase());
        if let Some(code) = self.codes.iter().find(|c| !is_code(c)) {
            return Err(format!(
                "A country is given by its two letters, not by \"{}\".",
                code.chars().take(20).collect::<String>()
            ));
        }
        check_programs(&self.except_apps)
    }
    fn is_on(&self) -> bool {
        self.enabled
    }
    fn turn_off(&mut self) {
        self.enabled = false;
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct BlockedCountry {
    code: String,
    count: u64,
    last_app: String,
    last_time: i64,
}

#[derive(Debug, Serialize)]
pub struct CountriesStatus {
    #[serde(flatten)]
    pub settings: CountrySettings,
    pub available: bool,
    pub error: Option<String>,
    pub data_date: Option<i64>,
    pub ranges: usize,
    pub blocked_today: Vec<BlockedCountry>,
}

pub struct Countries {
    pub saved: Saved<CountrySettings>,
    pub blocks: CountryBlocks,
    /// The countries and the date of the data that were read last, also if that failed.
    pub read: Option<(Vec<String>, i64)>,
    pub problem: Option<String>,
    today: i64,
    blocked: BTreeMap<String, BlockedCountry>,
}

impl Countries {
    pub fn new(saved: Saved<CountrySettings>) -> Self {
        Self {
            saved,
            blocks: CountryBlocks::default(),
            read: None,
            problem: None,
            today: 0,
            blocked: BTreeMap::new(),
        }
    }

    pub fn count(&mut self, code: String, path: &str, now: i64, today: i64) {
        self.start_day(today);
        let row = self
            .blocked
            .entry(code.clone())
            .or_insert_with(|| BlockedCountry {
                code,
                count: 0,
                last_app: String::new(),
                last_time: 0,
            });
        row.count += 1;
        row.last_app = file_name(path).into();
        row.last_time = now;
    }

    pub fn blocked_today(&mut self, today: i64) -> Vec<BlockedCountry> {
        self.start_day(today);
        let mut rows: Vec<_> = self.blocked.values().cloned().collect();
        rows.sort_by_key(|r| std::cmp::Reverse(r.count));
        rows
    }

    fn start_day(&mut self, today: i64) {
        if self.today != today {
            self.today = today;
            self.blocked.clear();
        }
    }
}
