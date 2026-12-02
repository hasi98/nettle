// SPDX-License-Identifier: GPL-3.0-or-later

//! Development-only fake data generator activated by `NETTLE_UI_DEMO=1` in debug builds.

use std::time::{SystemTime, UNIX_EPOCH};

use crate::service_client::{
    AppDomainRow, AppSummary, AppUsageSeries, ConnectionRow, EnrichmentStatus, GeoIpStatus,
    GroupRow, LiveAppRate, LiveTick, ServiceStatus, UsagePoint, UsageResponse,
};

pub fn is_demo_mode() -> bool {
    cfg!(debug_assertions) && std::env::var_os("NETTLE_UI_DEMO").is_some_and(|v| v == "1")
}

struct DemoApp {
    id: i64,
    name: &'static str,
    exe_path: &'static str,
    base_down: u64,
    base_up: u64,
}

const DEMO_APPS: [DemoApp; 5] = [
    DemoApp {
        id: 1,
        name: "Mozilla Firefox",
        exe_path: r"C:\Program Files\Mozilla Firefox\firefox.exe",
        base_down: 1_850_000,
        base_up: 140_000,
    },
    DemoApp {
        id: 2,
        name: "Spotify",
        exe_path: r"C:\Users\Demo\AppData\Roaming\Spotify\Spotify.exe",
        base_down: 420_000,
        base_up: 35_000,
    },
    DemoApp {
        id: 3,
        name: "Docker Desktop",
        exe_path: r"C:\Program Files\Docker\Docker\Docker Desktop.exe",
        base_down: 310_000,
        base_up: 95_000,
    },
    DemoApp {
        id: 4,
        name: "Slack",
        exe_path: r"C:\Users\Demo\AppData\Local\slack\slack.exe",
        base_down: 95_000,
        base_up: 28_000,
    },
    DemoApp {
        id: 5,
        name: "Visual Studio Code",
        exe_path: r"C:\Users\Demo\AppData\Local\Programs\Microsoft VS Code\Code.exe",
        base_down: 64_000,
        base_up: 18_000,
    },
];

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(1_796_100_000)
}

pub fn demo_status() -> ServiceStatus {
    ServiceStatus {
        version: "0.1.0-demo".to_string(),
        uptime_secs: 4_320,
        capture_running: true,
        dropped_events: 0,
        db_size_bytes: 1_245_184,
    }
}

pub fn demo_apps() -> Vec<AppSummary> {
    DEMO_APPS
        .iter()
        .map(|app| AppSummary {
            app_id: app.id,
            name: app.name.to_string(),
            exe_path: app.exe_path.to_string(),
            today_bytes_down: app.base_down * 180,
            today_bytes_up: app.base_up * 180,
            down_bps: app.base_down,
            up_bps: app.base_up,
        })
        .collect()
}

pub fn demo_tick(step: u64) -> LiveTick {
    let ts = now_secs();
    let mut total_down = 0u64;
    let mut total_up = 0u64;
    let mut apps = Vec::with_capacity(DEMO_APPS.len());

    for (idx, app) in DEMO_APPS.iter().enumerate() {
        let wave = ((step as f64 * 0.45 + idx as f64 * 1.3).sin() + 1.2) * 0.65;
        let down = (app.base_down as f64 * wave) as u64;
        let up = (app.base_up as f64 * wave) as u64;
        total_down += down;
        total_up += up;
        apps.push(LiveAppRate {
            exe_path: app.exe_path.to_string(),
            name: app.name.to_string(),
            down_bps: down,
            up_bps: up,
        });
    }

    LiveTick {
        ts,
        total_down_bps: total_down,
        total_up_bps: total_up,
        dropped_events: 0,
        apps,
    }
}

pub fn demo_usage(from: i64, to: i64, resolution: Option<String>, app_id: Option<i64>) -> UsageResponse {
    let span = (to - from).max(60);
    let res = resolution.unwrap_or_else(|| {
        if span <= 3 * 3600 {
            "1m".to_string()
        } else if span <= 14 * 86400 {
            "1h".to_string()
        } else {
            "1d".to_string()
        }
    });

    let step = match res.as_str() {
        "1d" => 86400,
        "1h" => 3600,
        _ => 60,
    };

    let series = DEMO_APPS
        .iter()
        .filter(|a| app_id.is_none_or(|id| id == a.id))
        .map(|app| {
            let mut points = Vec::new();
            let mut t = (from / step) * step;
            let mut i = 0usize;
            while t <= to && points.len() < 400 {
                let factor = ((i as f64 * 0.35 + app.id as f64).sin() + 1.4) * 0.5;
                points.push(UsagePoint {
                    ts: t,
                    bytes_down: ((app.base_down * step as u64 / 4) as f64 * factor) as u64,
                    bytes_up: ((app.base_up * step as u64 / 4) as f64 * factor) as u64,
                });
                t += step;
                i += 1;
            }
            AppUsageSeries {
                app_id: app.id,
                name: app.name.to_string(),
                exe_path: app.exe_path.to_string(),
                points,
            }
        })
        .collect();

    UsageResponse {
        resolution: res,
        from,
        to,
        series,
    }
}

pub fn demo_connections(app_id: Option<i64>) -> Vec<ConnectionRow> {
    let ts = now_secs();
    let day_ts = (ts / 86400) * 86400;
    let endpoints = [
        (1, "out", "tcp", "104.16.132.229", 443, 8_420_000, 320_000, Some("cdn.cloudflare.net"), Some("dns-query"), false, Some("US"), Some(13335), Some("Cloudflare, Inc."), Some("https"), true),
        (1, "out", "udp", "172.217.16.206", 443, 3_150_000, 410_000, Some("www.google.com"), Some("dns-query"), false, Some("US"), Some(15169), Some("Google LLC"), Some("https"), true),
        (2, "out", "tcp", "35.186.224.25", 4070, 5_210_000, 180_000, Some("ap-gew1.spotify.com"), Some("reverse-dns"), true, Some("DE"), Some(15169), Some("Google Cloud"), None, false),
        (3, "out", "tcp", "52.22.14.91", 443, 2_890_000, 640_000, Some("registry-1.docker.io"), Some("dns-query"), false, Some("US"), Some(14618), Some("Amazon.com, Inc."), Some("https"), true),
        (4, "out", "tcp", "54.192.151.12", 443, 980_000, 210_000, Some("slack.com"), Some("dns-query"), false, Some("US"), Some(16509), Some("Amazon CloudFront"), Some("https"), true),
        (5, "out", "tcp", "140.82.121.4", 443, 740_000, 115_000, Some("github.com"), Some("dns-query"), false, Some("GB"), Some(36459), Some("GitHub, Inc."), Some("https"), true),
    ];

    endpoints
        .iter()
        .enumerate()
        .filter(|(_, (aid, ..))| app_id.is_none_or(|id| id == *aid))
        .map(
            |(idx, (aid, dir, proto, addr, port, down, up, dom, src, hint, cc, asn, org, svc, enc))| {
                ConnectionRow {
                    id: (idx + 1) as i64,
                    app_id: *aid,
                    day_ts,
                    direction: (*dir).to_string(),
                    proto: (*proto).to_string(),
                    remote_addr: (*addr).to_string(),
                    remote_port: *port,
                    first_seen: ts - 1800,
                    last_seen: ts - (idx as i64 * 12),
                    bytes_down: *down,
                    bytes_up: *up,
                    domain: dom.map(str::to_string),
                    domain_source: src.map(str::to_string),
                    domain_is_hint: *hint,
                    country_code: cc.map(str::to_string),
                    asn: *asn,
                    asn_org: org.map(str::to_string),
                    service: svc.map(str::to_string),
                    likely_encrypted: *enc,
                }
            },
        )
        .collect()
}

pub fn demo_app_domains(app_id: i64) -> Vec<AppDomainRow> {
    demo_connections(Some(app_id))
        .into_iter()
        .filter_map(|c| {
            let domain = c.domain?;
            Some(AppDomainRow {
                domain,
                domain_source: c.domain_source.unwrap_or_else(|| "dns-query".to_string()),
                country_code: c.country_code,
                first_seen: c.first_seen,
                last_seen: c.last_seen,
                bytes_down: c.bytes_down,
                bytes_up: c.bytes_up,
            })
        })
        .collect()
}

pub fn demo_groups(by: &str) -> Vec<GroupRow> {
    match by {
        "country" => vec![
            GroupRow {
                key: "US".to_string(),
                label: "US".to_string(),
                country_code: Some("US".to_string()),
                bytes_down: 15_440_000,
                bytes_up: 1_580_000,
                connection_count: 4,
            },
            GroupRow {
                key: "DE".to_string(),
                label: "DE".to_string(),
                country_code: Some("DE".to_string()),
                bytes_down: 5_210_000,
                bytes_up: 180_000,
                connection_count: 1,
            },
            GroupRow {
                key: "GB".to_string(),
                label: "GB".to_string(),
                country_code: Some("GB".to_string()),
                bytes_down: 740_000,
                bytes_up: 115_000,
                connection_count: 1,
            },
        ],
        "asn" => vec![
            GroupRow {
                key: "13335".to_string(),
                label: "Cloudflare, Inc.".to_string(),
                country_code: Some("US".to_string()),
                bytes_down: 8_420_000,
                bytes_up: 320_000,
                connection_count: 1,
            },
            GroupRow {
                key: "15169".to_string(),
                label: "Google LLC".to_string(),
                country_code: Some("US".to_string()),
                bytes_down: 8_360_000,
                bytes_up: 590_000,
                connection_count: 2,
            },
        ],
        "port" => vec![
            GroupRow {
                key: "443".to_string(),
                label: "443 (https)".to_string(),
                country_code: None,
                bytes_down: 16_180_000,
                bytes_up: 1_695_000,
                connection_count: 5,
            },
            GroupRow {
                key: "4070".to_string(),
                label: "4070".to_string(),
                country_code: None,
                bytes_down: 5_210_000,
                bytes_up: 180_000,
                connection_count: 1,
            },
        ],
        "protocol" => vec![
            GroupRow {
                key: "tcp".to_string(),
                label: "TCP".to_string(),
                country_code: None,
                bytes_down: 18_240_000,
                bytes_up: 1_465_000,
                connection_count: 5,
            },
            GroupRow {
                key: "udp".to_string(),
                label: "UDP".to_string(),
                country_code: None,
                bytes_down: 3_150_000,
                bytes_up: 410_000,
                connection_count: 1,
            },
        ],
        _ => vec![GroupRow {
            key: "cdn.cloudflare.net".to_string(),
            label: "cdn.cloudflare.net".to_string(),
            country_code: Some("US".to_string()),
            bytes_down: 8_420_000,
            bytes_up: 320_000,
            connection_count: 1,
        }],
    }
}

pub fn demo_enrichment_status() -> EnrichmentStatus {
    EnrichmentStatus {
        geoip: GeoIpStatus {
            city_db_date: Some(now_secs() as u64 - 86400),
            asn_db_date: Some(now_secs() as u64 - 86400),
            source: "DB-IP Lite (CC BY 4.0) — https://db-ip.com".to_string(),
        },
        rdns_queue_depth: 0,
        rdns_cache_size: 42,
        dns_cache_size: 128,
        dropped_lookups: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn demo_generator_produces_five_apps_and_varying_ticks() {
        let apps = demo_apps();
        assert_eq!(apps.len(), 5);

        let t0 = demo_tick(0);
        let t1 = demo_tick(5);
        assert_eq!(t0.apps.len(), 5);
        assert!(t0.total_down_bps > 0);
        assert_ne!(t0.total_down_bps, t1.total_down_bps);

        let usage = demo_usage(1_796_083_200, 1_796_086_800, None, None);
        assert_eq!(usage.resolution, "1m");
        assert_eq!(usage.series.len(), 5);
        assert!(!usage.series[0].points.is_empty());
    }
}
