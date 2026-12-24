// SPDX-License-Identifier: GPL-3.0-or-later

//! Background alert detectors (first-app, new-hosts, and bandwidth spikes).

use std::collections::HashSet;
use std::net::IpAddr;

use serde_json::json;

use crate::storage::{local_midnight_utc, AlertRow, AlertSettings, Database, StorageError};

pub fn registrable_domain(host: &str) -> Option<String> {
    let trimmed = host.trim().trim_end_matches('.').to_ascii_lowercase();
    if trimmed.is_empty() || trimmed.parse::<IpAddr>().is_ok() {
        return None;
    }
    psl::domain_str(&trimmed).map(|d| d.to_string())
}

pub fn evaluate_alerts(
    db: &Database,
    now_utc: i64,
    tz_offset_secs: i64,
) -> Result<Vec<AlertRow>, StorageError> {
    let settings = db.read_alert_settings()?;
    let mut created = Vec::new();

    evaluate_first_app(db, &settings, now_utc, &mut created)?;
    evaluate_new_hosts(db, &settings, now_utc, tz_offset_secs, &mut created)?;
    evaluate_spikes(db, &settings, now_utc, &mut created)?;
    evaluate_data_plan(db, &settings, now_utc, tz_offset_secs, &mut created)?;

    Ok(created)
}

fn evaluate_first_app(
    db: &Database,
    settings: &AlertSettings,
    now_utc: i64,
    created: &mut Vec<AlertRow>,
) -> Result<(), StorageError> {
    let candidates = db.read_new_app_candidates(
        now_utc,
        settings.first_app_debounce_secs,
        settings.first_app_min_bytes,
    )?;

    for c in candidates {
        db.mark_app_known(c.app_id, now_utc)?;

        if !settings.history_first_app {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.name,
                "first-app skipped: history_first_app disabled"
            );
            continue;
        }
        if db.is_app_muted(c.app_id)? {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.name,
                "first-app skipped: app is muted"
            );
            continue;
        }

        let total = c.bytes_down.saturating_add(c.bytes_up);
        let hosts_summary: Vec<String> = c
            .sample_hosts
            .iter()
            .map(|h| match &h.country_code {
                Some(cc) if !cc.is_empty() => format!("{} ({})", h.host, cc),
                _ => h.host.clone(),
            })
            .collect();

        let title = format!("First network activity: {}", c.name);
        let mut body = format!(
            "{} ({}) sent {} and received {} on its first observed activity.",
            c.name,
            c.exe_path,
            format_bytes(c.bytes_up, settings.binary_units),
            format_bytes(c.bytes_down, settings.binary_units)
        );
        if let Some(sha) = &c.sha256 {
            body.push_str(&format!(" SHA-256: {}.", sha));
        }
        if !hosts_summary.is_empty() {
            body.push_str(&format!(" First destinations: {}.", hosts_summary.join(", ")));
        }

        let data_json = json!({
            "exe_path": c.exe_path,
            "sha256": c.sha256,
            "bytes_down": c.bytes_down,
            "bytes_up": c.bytes_up,
            "total_bytes": total,
            "hosts": c.sample_hosts,
        })
        .to_string();

        let dedupe_key = format!("first-app:{}", c.app_id);
        if let Some(alert) = db.insert_alert_if_new(
            "first-app",
            "warning",
            Some(c.app_id),
            &title,
            &body,
            &data_json,
            &dedupe_key,
            now_utc,
        )? {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.name,
                total_bytes = total,
                "first-app alert fired"
            );
            created.push(alert);
        } else {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.name,
                "first-app skipped: already exists"
            );
        }
    }
    Ok(())
}

fn evaluate_new_hosts(
    db: &Database,
    settings: &AlertSettings,
    now_utc: i64,
    tz_offset_secs: i64,
    created: &mut Vec<AlertRow>,
) -> Result<(), StorageError> {
    if !settings.history_new_hosts {
        tracing::debug!("new-hosts skipped: history_new_hosts disabled");
        return Ok(());
    }

    let baseline_secs = settings.new_host_baseline_days * 86400;
    let baseline_started_at = db
        .get_meta("baseline_started_at")?
        .and_then(|v| v.parse::<i64>().ok())
        .unwrap_or(now_utc);

    if now_utc < baseline_started_at + baseline_secs {
        tracing::debug!(
            baseline_started_at,
            now_utc,
            "new-hosts skipped: global learning period active"
        );
        return Ok(());
    }

    let day_ts = local_midnight_utc(now_utc, tz_offset_secs);
    let baseline_cutoff_ts = now_utc - baseline_secs;
    let seen_window_cutoff_day_ts = day_ts - settings.new_host_seen_window_days * 86400;

    let candidates =
        db.read_new_host_candidates(day_ts, baseline_cutoff_ts, seen_window_cutoff_day_ts)?;

    for c in candidates {
        if db.is_app_muted(c.app_id)? {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.app_name,
                "new-hosts skipped: app is muted"
            );
            continue;
        }

        let prev_reg: HashSet<String> = c
            .prev_domains
            .iter()
            .filter_map(|d| registrable_domain(d))
            .collect();

        let filtered: Vec<String> = c
            .new_hosts
            .into_iter()
            .filter(|h| match registrable_domain(h) {
                Some(reg) => !prev_reg.contains(&reg),
                None => true,
            })
            .collect();

        if filtered.is_empty() {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.app_name,
                "new-hosts skipped: all domains matched existing registrable domains"
            );
            continue;
        }

        let count = filtered.len();
        let title = if count == 1 {
            format!("{} contacted 1 new host today", c.app_name)
        } else {
            format!("{} contacted {} new hosts today", c.app_name, count)
        };
        let preview: Vec<&str> = filtered.iter().take(5).map(|s| s.as_str()).collect();
        let body = format!(
            "{} ({}) contacted {} new destination(s) not seen in the last {} days: {}{}",
            c.app_name,
            c.exe_path,
            count,
            settings.new_host_seen_window_days,
            preview.join(", "),
            if count > 5 { ", ..." } else { "." }
        );
        let data_json = json!({
            "exe_path": c.exe_path,
            "day_ts": day_ts,
            "domains": filtered,
        })
        .to_string();
        let dedupe_key = format!("new-hosts:{}:{}", c.app_id, day_ts);

        if let Some(alert) = db.insert_alert_if_new(
            "new-hosts",
            "info",
            Some(c.app_id),
            &title,
            &body,
            &data_json,
            &dedupe_key,
            now_utc,
        )? {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.app_name,
                count,
                "new-hosts digest alert fired"
            );
            created.push(alert);
        } else {
            tracing::debug!(
                app_id = c.app_id,
                app = %c.app_name,
                day_ts,
                "new-hosts skipped: daily digest already exists"
            );
        }
    }

    Ok(())
}

fn evaluate_spikes(
    db: &Database,
    settings: &AlertSettings,
    now_utc: i64,
    created: &mut Vec<AlertRow>,
) -> Result<(), StorageError> {
    if !settings.history_spike {
        tracing::debug!("spike skipped: history_spike disabled");
        return Ok(());
    }

    let hour_ts = now_utc.div_euclid(3600) * 3600;
    let candidates = db.read_spike_candidates(now_utc, settings.spike_min_history_days)?;

    for c in candidates {
        if let Some(app_id) = c.app_id {
            if db.is_app_muted(app_id)? {
                tracing::debug!(
                    app_id,
                    app = %c.app_name,
                    "spike skipped: app is muted"
                );
                continue;
            }
        }

        let app_tag = c
            .app_id
            .map(|id| id.to_string())
            .unwrap_or_else(|| "total".to_string());

        check_spike_direction(
            db,
            settings,
            now_utc,
            hour_ts,
            &app_tag,
            c.app_id,
            &c.app_name,
            c.exe_path.as_deref(),
            "down",
            "warning",
            c.down_10m,
            c.p95_down_10m,
            settings.spike_min_down_bytes,
            created,
        )?;

        check_spike_direction(
            db,
            settings,
            now_utc,
            hour_ts,
            &app_tag,
            c.app_id,
            &c.app_name,
            c.exe_path.as_deref(),
            "up",
            "high",
            c.up_10m,
            c.p95_up_10m,
            settings.spike_min_up_bytes,
            created,
        )?;
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn check_spike_direction(
    db: &Database,
    settings: &AlertSettings,
    now_utc: i64,
    hour_ts: i64,
    app_tag: &str,
    app_id: Option<i64>,
    app_name: &str,
    exe_path: Option<&str>,
    direction: &str,
    severity: &str,
    bytes_10m: u64,
    p95_10m: Option<u64>,
    floor_bytes: u64,
    created: &mut Vec<AlertRow>,
) -> Result<(), StorageError> {
    if bytes_10m < floor_bytes {
        tracing::debug!(
            app = %app_name,
            direction,
            bytes_10m,
            floor_bytes,
            "spike skipped: below absolute floor"
        );
        return Ok(());
    }

    if let Some(p95) = p95_10m {
        let threshold = (p95 as f64) * settings.spike_multiplier;
        if (bytes_10m as f64) <= threshold {
            tracing::debug!(
                app = %app_name,
                direction,
                bytes_10m,
                p95,
                multiplier = settings.spike_multiplier,
                "spike skipped: below p95 multiplier"
            );
            return Ok(());
        }
    }

    let dir_label = if direction == "up" {
        "upload"
    } else {
        "download"
    };
    let title = format!(
        "{} {} spike ({})",
        app_name,
        dir_label,
        format_bytes(bytes_10m, settings.binary_units)
    );
    let baseline_str = p95_10m
        .map(|b| format_bytes(b, settings.binary_units))
        .unwrap_or_else(|| "insufficient history (floor only)".to_string());
    let body = format!(
        "{} transferred {} {} in the last 10 minutes (typical 95th percentile: {}).",
        app_name,
        format_bytes(bytes_10m, settings.binary_units),
        dir_label,
        baseline_str
    );

    let data_json = json!({
        "exe_path": exe_path,
        "direction": direction,
        "bytes_10m": bytes_10m,
        "p95_10m": p95_10m,
        "floor_bytes": floor_bytes,
        "multiplier": settings.spike_multiplier,
        "peak_at": now_utc,
    })
    .to_string();

    let dedupe_key = format!("spike:{}:{}:{}", app_tag, direction, hour_ts);
    let (row, was_created) = db.upsert_spike_alert(
        severity,
        app_id,
        &title,
        &body,
        &data_json,
        &dedupe_key,
        now_utc,
    )?;

    tracing::debug!(
        app = %app_name,
        direction,
        bytes_10m,
        p95_10m = ?p95_10m,
        was_created,
        "spike alert evaluated"
    );
    if was_created {
        created.push(row);
    }
    Ok(())
}

pub fn format_bytes(bytes: u64, binary: bool) -> String {
    let base: f64 = if binary { 1024.0 } else { 1000.0 };
    let kb = base;
    let mb = base * base;
    let gb = mb * base;
    let tb = gb * base;
    let (u_kb, u_mb, u_gb, u_tb) = if binary {
        ("KiB", "MiB", "GiB", "TiB")
    } else {
        ("KB", "MB", "GB", "TB")
    };
    let b = bytes as f64;
    if b >= tb {
        format!("{:.2} {u_tb}", b / tb)
    } else if b >= gb {
        format!("{:.2} {u_gb}", b / gb)
    } else if b >= mb {
        format!("{:.2} {u_mb}", b / mb)
    } else if b >= kb {
        format!("{:.1} {u_kb}", b / kb)
    } else {
        format!("{bytes} B")
    }
}

fn evaluate_data_plan(
    db: &Database,
    settings: &AlertSettings,
    now_utc: i64,
    tz_offset_secs: i64,
    created: &mut Vec<AlertRow>,
) -> Result<(), StorageError> {
    if !settings.history_data_plan {
        return Ok(());
    }
    let status = db.read_data_plan_status(now_utc, tz_offset_secs)?;
    if !status.config.enabled || status.config.limit_bytes == 0 {
        return Ok(());
    }

    let pct = status.used_pct;
    let mut thresholds: Vec<(u8, &str)> = Vec::new();
    if status.config.warn_pct_1 > 0 && status.config.warn_pct_1 < 100 {
        thresholds.push((status.config.warn_pct_1, "warning"));
    }
    if status.config.warn_pct_2 > 0
        && status.config.warn_pct_2 < 100
        && status.config.warn_pct_2 != status.config.warn_pct_1
    {
        thresholds.push((status.config.warn_pct_2, "warning"));
    }
    if status.config.warn_at_100 {
        thresholds.push((100, "high"));
    }
    thresholds.sort_by_key(|(t, _)| *t);

    if let Some(&(crossed_pct, severity)) = thresholds
        .iter()
        .rev()
        .find(|&&(t, _)| pct >= f64::from(t))
    {
        let dedupe_key = format!("data-plan:{}:{crossed_pct}", status.cycle_start_ts);
        let used_str = format_bytes(status.used_bytes, settings.binary_units);
        let limit_str = format_bytes(status.config.limit_bytes, settings.binary_units);
        let title = if crossed_pct >= 100 {
            format!("Data plan limit reached ({used_str} / {limit_str})")
        } else {
            format!("Data plan at {crossed_pct}% ({used_str} / {limit_str})")
        };
        let body = if status.overage_bytes > 0 {
            format!(
                "Exceeded {} limit by {}.",
                status.config.cycle,
                format_bytes(status.overage_bytes, settings.binary_units)
            )
        } else {
            format!(
                "{} remaining in your {} cycle.",
                format_bytes(status.remaining_bytes, settings.binary_units),
                status.config.cycle
            )
        };
        let data_json = json!({
            "threshold_pct": crossed_pct,
            "used_pct": (pct * 10.0).round() / 10.0,
            "used_bytes": status.used_bytes,
            "limit_bytes": status.config.limit_bytes,
            "remaining_bytes": status.remaining_bytes,
            "overage_bytes": status.overage_bytes,
            "cycle": status.config.cycle,
            "toast_enabled": settings.toast_data_plan,
        })
        .to_string();
        if let Some(alert) = db.insert_alert_if_new(
            "data-plan",
            severity,
            None,
            &title,
            &body,
            &data_json,
            &dedupe_key,
            now_utc,
        )? {
            created.push(alert);
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{
        AlertQuery, AppBatchEntry, AppDomainKey, AppDomainTotals, ConnectionKey, ConnectionTotals,
        FlushBatch, HostRecord,
    };

    #[test]
    fn registrable_domain_uses_psl() {
        assert_eq!(
            registrable_domain("cdn1.example.com."),
            Some("example.com".to_string())
        );
        assert_eq!(
            registrable_domain("cdn2.example.com"),
            Some("example.com".to_string())
        );
        assert_eq!(
            registrable_domain("a.b.example.co.uk"),
            Some("example.co.uk".to_string())
        );
        assert_eq!(registrable_domain("1.1.1.1"), None);
    }

    #[test]
    fn first_app_respects_debounce_and_floor() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;

        let mut batch = FlushBatch::default();
        batch.apps.insert(
            "C:\\new.exe".to_string(),
            AppBatchEntry {
                name: "new.exe".to_string(),
                sha256: Some("deadbeef".to_string()),
                first_seen: now - 30, // only 30s ago -> debounced
                last_seen: now,
            },
        );
        batch
            .usage_1m
            .insert(("C:\\new.exe".to_string(), (now / 60) * 60), (20_000, 5_000));
        db.flush_batch(&batch, 500).unwrap();

        assert!(evaluate_alerts(&db, now, 0).unwrap().is_empty());

        // Advance past 60s debounce.
        let alerts = evaluate_alerts(&db, now + 40, 0).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "first-app");
        assert_eq!(alerts[0].severity, "warning");

        // Second evaluation should not duplicate.
        assert!(evaluate_alerts(&db, now + 100, 0).unwrap().is_empty());
    }

    #[test]
    fn new_hosts_respects_baseline_and_registrable_allowlist() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        let old = now - 10 * 86400;
        db.set_meta("baseline_started_at", &old.to_string(), old)
            .unwrap();

        let mut b1 = FlushBatch::default();
        b1.apps.insert(
            "C:\\browser.exe".to_string(),
            AppBatchEntry {
                name: "browser.exe".to_string(),
                sha256: None,
                first_seen: old,
                last_seen: old,
            },
        );
        b1.usage_1m
            .insert(("C:\\browser.exe".to_string(), (old / 60) * 60), (1000, 1000));
        b1.app_domains.insert(
            AppDomainKey {
                exe_path: "C:\\browser.exe".to_string(),
                day_ts: local_midnight_utc(old, 0),
                domain: "cdn1.example.com".to_string(),
            },
            AppDomainTotals {
                domain_source: "dns-query",
                first_seen: old,
                last_seen: old,
                bytes_down: 100,
                bytes_up: 50,
            },
        );
        db.flush_batch(&b1, 500).unwrap();
        // Mark browser known without alerting.
        let app_id: i64 = db
            .connection()
            .query_row(
                "SELECT id FROM apps WHERE exe_path = 'C:\\browser.exe'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.mark_app_known(app_id, old).unwrap();

        // Today: contact cdn2.example.com (same registrable -> skipped) AND brandnew.org (fires!)
        let today = local_midnight_utc(now, 0);
        let mut b2 = FlushBatch::default();
        b2.apps.insert(
            "C:\\browser.exe".to_string(),
            AppBatchEntry {
                name: "browser.exe".to_string(),
                sha256: None,
                first_seen: old,
                last_seen: now,
            },
        );
        b2.app_domains.insert(
            AppDomainKey {
                exe_path: "C:\\browser.exe".to_string(),
                day_ts: today,
                domain: "cdn2.example.com".to_string(),
            },
            AppDomainTotals {
                domain_source: "dns-query",
                first_seen: now,
                last_seen: now,
                bytes_down: 200,
                bytes_up: 100,
            },
        );
        b2.app_domains.insert(
            AppDomainKey {
                exe_path: "C:\\browser.exe".to_string(),
                day_ts: today,
                domain: "brandnew.org".to_string(),
            },
            AppDomainTotals {
                domain_source: "dns-query",
                first_seen: now,
                last_seen: now,
                bytes_down: 200,
                bytes_up: 100,
            },
        );
        b2.connections.insert(
            ConnectionKey {
                exe_path: "C:\\browser.exe".to_string(),
                day_ts: today,
                direction: "out",
                proto: "tcp",
                remote_addr: "93.184.216.34".to_string(),
                remote_port: 443,
            },
            ConnectionTotals {
                first_seen: now,
                last_seen: now,
                bytes_down: 200,
                bytes_up: 100,
                domain: Some("brandnew.org".to_string()),
                domain_source: Some("dns-query"),
            },
        );
        db.flush_batch(&b2, 500).unwrap();

        let alerts = evaluate_alerts(&db, now, 0).unwrap();
        assert_eq!(alerts.len(), 1);
        assert_eq!(alerts[0].kind, "new-hosts");
        assert!(alerts[0].data_json.contains("brandnew.org"));
        assert!(!alerts[0].data_json.contains("cdn2.example.com"));
    }

    /// The owner of an address chooses its reverse DNS name, so that name must not hide the address.
    #[test]
    fn new_hosts_lists_an_address_that_only_has_a_reverse_dns_name() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        let old = now - 10 * 86400;
        db.set_meta("baseline_started_at", &old.to_string(), old).unwrap();

        let mut batch = FlushBatch::default();
        batch.apps.insert(
            "C:\\app.exe".to_string(),
            AppBatchEntry { name: "app.exe".to_string(), sha256: None, first_seen: old, last_seen: now },
        );
        for remote_addr in ["203.0.113.7", "203.0.113.8"] {
            batch.connections.insert(
                ConnectionKey {
                    exe_path: "C:\\app.exe".to_string(),
                    day_ts: local_midnight_utc(now, 0),
                    direction: "out",
                    proto: "tcp",
                    remote_addr: remote_addr.to_string(),
                    remote_port: 443,
                },
                ConnectionTotals {
                    first_seen: now,
                    last_seen: now,
                    bytes_down: 200,
                    bytes_up: 100,
                    domain: None,
                    domain_source: None,
                },
            );
        }
        db.flush_batch(&batch, 500).unwrap();
        let app = db.find_app_by_exe_path("C:\\app.exe").unwrap().unwrap();
        db.mark_app_known(app.id, old).unwrap();
        for (ip, domain, source) in [
            ("203.0.113.7", "update.microsoft.com", "reverse-dns"),
            ("203.0.113.8", "www.example.com", "dns-query"),
        ] {
            db.upsert_hosts(&[HostRecord {
                ip: ip.to_string(),
                domain: Some(domain.to_string()),
                domain_source: Some(source.to_string()),
                country_code: None,
                asn: None,
                asn_org: None,
                resolved_at: now,
                expires_at: now + 86400,
            }])
            .unwrap();
        }

        let alerts = evaluate_alerts(&db, now, 0).unwrap();
        assert_eq!(alerts.len(), 1);
        assert!(alerts[0].data_json.contains("203.0.113.7"), "{}", alerts[0].data_json);
        assert!(!alerts[0].data_json.contains("203.0.113.8"), "{}", alerts[0].data_json);
    }

    #[test]
    fn spike_detector_updates_peak_within_cooldown_and_distinguishes_upload_high() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 1_800_000_000i64;
        let min_ts = (now / 60) * 60;

        let mut b = FlushBatch::default();
        b.apps.insert(
            "C:\\uploader.exe".to_string(),
            AppBatchEntry {
                name: "uploader.exe".to_string(),
                sha256: None,
                first_seen: now - 3600,
                last_seen: now,
            },
        );
        b.usage_1m.insert(
            ("C:\\uploader.exe".to_string(), min_ts),
            (1_000_000, 60 * 1024 * 1024),
        );
        db.flush_batch(&b, 500).unwrap();
        let app_id: i64 = db
            .connection()
            .query_row(
                "SELECT id FROM apps WHERE exe_path = 'C:\\uploader.exe'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        db.mark_app_known(app_id, now - 3600).unwrap();

        let alerts = evaluate_alerts(&db, now, 0).unwrap();
        // Should fire app upload spike AND total-network upload spike (both high).
        assert_eq!(alerts.len(), 2);
        assert!(alerts
            .iter()
            .all(|a| a.kind == "spike" && a.severity == "high"));

        // Add more upload bytes in the same hour -> updates peak in place, no new alerts.
        let mut b2 = FlushBatch::default();
        b2.apps.insert(
            "C:\\uploader.exe".to_string(),
            AppBatchEntry {
                name: "uploader.exe".to_string(),
                sha256: None,
                first_seen: now - 3600,
                last_seen: now + 60,
            },
        );
        b2.usage_1m
            .insert(("C:\\uploader.exe".to_string(), min_ts), (0, 20 * 1024 * 1024));
        db.flush_batch(&b2, 500).unwrap();

        let alerts2 = evaluate_alerts(&db, now + 60, 0).unwrap();
        assert!(alerts2.is_empty());

        let stored = db.read_alerts(&AlertQuery::default()).unwrap();
        assert_eq!(stored.len(), 2);
        assert!(stored[0].data_json.contains("83886080"));
    }

    #[test]
    fn data_plan_fires_threshold_alerts_once_per_cycle() {
        let mut db = Database::open_in_memory().unwrap();
        let now = 86400 * 10 + 3600;
        let cfg = crate::storage::DataPlanConfig {
            enabled: true,
            limit_bytes: 1_000_000,
            cycle: "daily".to_string(),
            reset_day: 1,
            custom_start_ts: 0,
            offset_bytes: 0,
            warn_pct_1: 75,
            warn_pct_2: 90,
            warn_at_100: true,
            exclude_lan: true,
            updated_at: now,
        };
        db.write_data_plan_config(&cfg, now).unwrap();

        let mut b = FlushBatch::default();
        b.apps.insert(
            "C:\\browser.exe".to_string(),
            AppBatchEntry {
                name: "browser.exe".to_string(),
                sha256: None,
                first_seen: now - 120,
                last_seen: now,
            },
        );
        b.usage_1m
            .insert(("C:\\browser.exe".to_string(), (now / 60) * 60), (800_000, 0));
        db.flush_batch(&b, 500).unwrap();

        let alerts1 = evaluate_alerts(&db, now, 0).unwrap();
        let plan1: Vec<_> = alerts1.iter().filter(|a| a.kind == "data-plan").collect();
        assert_eq!(plan1.len(), 1);
        assert_eq!(plan1[0].severity, "warning");
        assert!(plan1[0].title.contains("75%"));

        // Re-evaluating at 80% does not duplicate the 75% alert.
        let alerts2 = evaluate_alerts(&db, now + 30, 0).unwrap();
        assert!(!alerts2.iter().any(|a| a.kind == "data-plan"));

        // Crossing 100% fires the high-severity limit alert.
        let mut b2 = FlushBatch::default();
        b2.apps.insert(
            "C:\\browser.exe".to_string(),
            AppBatchEntry {
                name: "browser.exe".to_string(),
                sha256: None,
                first_seen: now - 120,
                last_seen: now + 60,
            },
        );
        b2.usage_1m
            .insert(("C:\\browser.exe".to_string(), ((now + 60) / 60) * 60), (250_000, 0));
        db.flush_batch(&b2, 500).unwrap();

        let alerts3 = evaluate_alerts(&db, now + 60, 0).unwrap();
        let plan3: Vec<_> = alerts3.iter().filter(|a| a.kind == "data-plan").collect();
        assert_eq!(plan3.len(), 1);
        assert_eq!(plan3[0].severity, "high");
        assert!(plan3[0].title.contains("limit reached"));
    }

    #[test]
    fn formats_bytes_in_decimal_and_binary_modes() {
        assert_eq!(format_bytes(1_000_000, false), "1.00 MB");
        assert_eq!(format_bytes(1_000_000, true), "976.6 KiB");
        assert_eq!(format_bytes(1_048_576, false), "1.05 MB");
        assert_eq!(format_bytes(1_048_576, true), "1.00 MiB");
        assert_eq!(format_bytes(2_000_000_000, false), "2.00 GB");
        assert_eq!(format_bytes(1_073_741_824, true), "1.00 GiB");
        assert_eq!(format_bytes(0, false), "0 B");
        assert_eq!(format_bytes(0, true), "0 B");
    }
}
