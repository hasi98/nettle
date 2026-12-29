// SPDX-License-Identifier: GPL-3.0-or-later
//! Explicit, elevated live smoke test. Run through scripts/test-speed-limits.ps1.
#[path = "../src/divert.rs"]
#[allow(dead_code)]
mod divert;
#[path = "../src/speed_engine.rs"]
#[allow(dead_code)]
mod speed_engine;
#[path = "../src/speed_primitives.rs"]
mod speed_primitives;
#[path = "../src/speed_snapshot.rs"]
mod speed_snapshot;

use nettle_rules::{Owner, Rate};
use speed_engine::{Engine, EngineRule, LowRates};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn curl(exe: &std::path::Path, args: &[&str]) -> Result<Child, String> {
    Command::new(exe)
        .args([
            "-q",
            "--ipv4",
            "--http1.1",
            "--fail",
            "--silent",
            "--show-error",
            "--max-time",
            "40",
            "--resolve",
            "speed.cloudflare.com:443:172.66.0.218",
            "--output",
            "NUL",
            "--write-out",
            "%{size_download},%{size_upload},%{time_total}",
        ])
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e.to_string())
}

fn rate(bps: u64) -> Rate {
    Rate { bps, owner: Owner::Manual(1) }
}

fn main() -> Result<(), String> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.get(1).and_then(|s| s.to_str()) != Some("--live") || args.len() != 4 {
        return Err("Use the guarded test-speed-limits.ps1 runner.".into());
    }
    if !nettle_service::is_elevated().map_err(|e| e.to_string())? {
        return Err("Administrator permission is required.".into());
    }
    let exe = std::path::PathBuf::from(&args[2])
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let upload = std::path::PathBuf::from(&args[3])
        .canonicalize()
        .map_err(|e| e.to_string())?;
    let upload_arg = format!("@{}", upload.display());
    let rule = EngineRule {
        low: None,
        exe_path: exe
            .display()
            .to_string()
            .trim_start_matches(r"\\?\")
            .to_string(),
        upload: Some(rate(256 * 1024)),
        download: Some(rate(512 * 1024)),
    };
    let engine = Engine::start(&[rule])?;
    let start = Instant::now();
    let children = vec![
        curl(&exe, &["https://speed.cloudflare.com/__down?bytes=2097152"])?,
        curl(&exe, &["https://speed.cloudflare.com/__down?bytes=2097152"])?,
        curl(
            &exe,
            &[
                "--data-binary",
                &upload_arg,
                "https://speed.cloudflare.com/__up",
            ],
        )?,
    ];
    let mut results = Vec::new();
    for child in children {
        let output = child.wait_with_output().map_err(|e| e.to_string())?;
        if !output.status.success() {
            return Err(format!(
                "curl failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        results.push(String::from_utf8_lossy(&output.stdout).trim().to_string());
    }
    let elapsed = start.elapsed();
    if let Some(warning) = engine.warning() {
        return Err(format!("Limiter reported a warning: {warning}"));
    }
    if !engine.is_running() {
        return Err("Limiter stopped during transfer.".into());
    }
    drop(engine);
    println!("capped download/download/upload bytes,time: {results:?}; wall={elapsed:?}");
    if elapsed < Duration::from_secs(4) {
        return Err("Transfer finished too quickly to demonstrate the cap.".into());
    }
    let recovery = curl(&exe, &["https://speed.cloudflare.com/__down?bytes=1048576"])?
        .wait_with_output()
        .map_err(|e| e.to_string())?;
    if !recovery.status.success() {
        return Err("Recovery transfer failed.".into());
    }
    println!(
        "after release: {}",
        String::from_utf8_lossy(&recovery.stdout)
    );
    let engine = Engine::start(&[EngineRule {
        low: None,
        exe_path: exe
            .display()
            .to_string()
            .trim_start_matches(r"\\?\")
            .to_string(),
        upload: None,
        download: Some(rate(512 * 1024)),
    }])?;
    let recovery_start = Instant::now();
    let transfer = curl(&exe, &["https://speed.cloudflare.com/__down?bytes=8388608"])?;
    std::thread::sleep(Duration::from_secs(2));
    drop(engine);
    let output = transfer.wait_with_output().map_err(|e| e.to_string())?;
    let elapsed = recovery_start.elapsed();
    if !output.status.success() || elapsed > Duration::from_secs(12) {
        return Err(format!(
            "Mid-transfer recovery failed after {elapsed:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    println!(
        "mid-transfer release: {} wall={elapsed:?}",
        String::from_utf8_lossy(&output.stdout)
    );
    let existing_start = Instant::now();
    let existing = curl(
        &exe,
        &[
            "--limit-rate",
            "2M",
            "https://speed.cloudflare.com/__down?bytes=8388608",
        ],
    )?;
    let deadline = Instant::now() + Duration::from_secs(5);
    while !speed_snapshot::existing_tcp_flows()
        .iter()
        .any(|(pid, _)| *pid == existing.id())
    {
        if Instant::now() >= deadline {
            return Err("Could not observe the existing TCP connection.".into());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    // Exercise dynamic Low rates on an existing flow, inside a looser per-app cap.
    let low = |download| EngineRule {
        low: Some(LowRates { download: Some(download), upload: Some(1024 * 1024) }),
        exe_path: exe.display().to_string().trim_start_matches(r"\\?\").to_string(),
        upload: None,
        download: Some(rate(2 * 1024 * 1024)),
    };
    let engine = Engine::start(&[low(512 * 1024)])?;
    for n in 0..8 {
        std::thread::sleep(Duration::from_millis(250));
        engine.set_rates(&[low((384 + n * 16) * 1024)])?;
    }
    let output = existing.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() || !engine.is_running() {
        return Err(format!(
            "Existing TCP test failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    drop(engine);
    if existing_start.elapsed() < Duration::from_secs(6) {
        return Err("Existing TCP transfer completed too quickly to demonstrate the cap.".into());
    }
    println!(
        "existing TCP limit: {} wall={:?}",
        String::from_utf8_lossy(&output.stdout),
        existing_start.elapsed()
    );
    Ok(())
}
