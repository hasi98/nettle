// SPDX-License-Identifier: GPL-3.0-or-later

//! Reads the identity key a server presents, and saves it once the user has compared it.
//!
//! This uses `ssh` itself and not `ssh-keyscan`, so that aliases and jump hosts of the user work.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::prelude::{Engine, BASE64_STANDARD, BASE64_STANDARD_NO_PAD};
use sha2::{Digest, Sha256};
use tokio::time::timeout;

use super::ssh::{base_args, command, explain, known_hosts_option, not_started, program, system_command};
use super::{error, other, Code, HostKey, Result, ServerInput};

/// One line of a known_hosts file, as SSH wrote it.
#[derive(Debug)]
struct Entry {
    line: String,
    host: String,
    key: HostKey,
}

fn parse(line: &str) -> Option<Entry> {
    let mut parts = line.split_whitespace();
    let (host, algorithm, encoded) = (parts.next()?, parts.next()?, parts.next()?);
    let blob = BASE64_STANDARD.decode(encoded).ok()?;
    let key_type = match algorithm {
        "ssh-ed25519" => "ED25519",
        "ssh-rsa" => "RSA",
        a if a.starts_with("ecdsa-sha2-") => "ECDSA",
        a if a.starts_with("sk-ssh-ed25519") => "ED25519-SK",
        a => a,
    };
    let fingerprint = format!("SHA256:{}", BASE64_STANDARD_NO_PAD.encode(Sha256::digest(blob)));
    Some(Entry {
        line: format!("{host} {algorithm} {encoded}"),
        host: host.into(),
        key: HostKey { key_type: key_type.into(), fingerprint },
    })
}

/// Connects without logging in. SSH writes a key it did not know to `temp`.
/// With `compare`, keys the user already has count too, so a changed key is an error.
async fn probe(server: &ServerInput, temp: &Path, compare: Option<&Path>) -> Result<Vec<Entry>> {
    let mut args = base_args(server);
    let known = match compare {
        Some(nettle_file) => known_hosts_option(&[temp, nettle_file], true),
        None => {
            args.extend(["-o".into(), "GlobalKnownHostsFile=/dev/null".into()]);
            known_hosts_option(&[temp], false)
        }
    };
    for option in ["StrictHostKeyChecking=accept-new", "HashKnownHosts=no", "PreferredAuthentications=none", "PubkeyAuthentication=no", &known] {
        args.extend(["-o".into(), option.into()]);
    }
    args.extend(["--".into(), server.host.clone(), "exit".into()]);
    let run = command(&args)?.stdin(std::process::Stdio::null()).output();
    let output = timeout(Duration::from_secs(20), run)
        .await
        .map_err(|_| error(Code::Unreachable, format!("{} did not answer in time. Try again.", server.host)))?
        .map_err(not_started)?;
    let saved = std::fs::read_to_string(temp).unwrap_or_default();
    let entries: Vec<_> = saved.lines().filter_map(parse).collect();
    if entries.is_empty() && !output.status.success() {
        let reason = explain(&String::from_utf8_lossy(&output.stderr), output.status.code(), server);
        // Being refused at the login is the expected end, after the key was checked.
        if reason.code != Code::AuthFailed {
            return Err(reason);
        }
    }
    Ok(entries)
}

/// The file that already has a key of any type for this host.
/// SSH alone treats a server that suddenly offers another type of key as new.
async fn find_known(host: &str, files: Vec<PathBuf>) -> Result<Option<PathBuf>> {
    let keygen = program()?.with_file_name("ssh-keygen");
    for file in files.into_iter().filter(|f| f.is_file()) {
        let mut find = system_command(&keygen);
        find.args(["-F", host, "-f"]).arg(&file).kill_on_drop(true).stdin(std::process::Stdio::null());
        let found = timeout(Duration::from_secs(10), find.output()).await.map_err(|_| other("ssh-keygen did not answer in time."))?;
        if found.map_err(not_started)?.status.success() {
            return Ok(Some(file));
        }
    }
    Ok(None)
}

/// The keys the server presents, and whether they are already trusted.
async fn present(server: &ServerInput, nettle_file: &Path) -> Result<(Vec<Entry>, bool)> {
    let temp = tempfile::tempdir().map_err(|e| other(format!("Could not make a temporary folder: {e}")))?;
    let entries = probe(server, &temp.path().join("new"), Some(nettle_file)).await?;
    if let Some(entry) = entries.first() {
        let mut files = vec![nettle_file.to_path_buf()];
        files.extend(super::ssh::home().map(|home| home.join(".ssh/known_hosts")));
        files.push("/etc/ssh/ssh_known_hosts".into());
        if let Some(file) = find_known(&entry.host, files).await? {
            return Err(error(Code::HostKeyChanged, format!("This server is known with another type of identity key than the {} key it shows now. That happens when a server is reinstalled, but it can also mean that someone is intercepting the connection. Ask the person who runs the server. If the change is expected, remove the old key in a terminal, then connect again:\nssh-keygen -R \"{}\" -f \"{}\"", entry.key.key_type, entry.host, file.display())));
        }
        return Ok((entries, false));
    }
    let entries = probe(server, &temp.path().join("known"), None).await?;
    if entries.is_empty() {
        return Err(other("The server did not show an identity key. Try again."));
    }
    Ok((entries, true))
}

pub async fn read(server: &ServerInput, nettle_file: &Path) -> Result<Vec<HostKey>> {
    Ok(present(server, nettle_file).await?.0.into_iter().map(|e| e.key).collect())
}

/// Saves the keys, but only if the server still shows the ones the user was shown.
pub async fn trust(server: &ServerInput, nettle_file: &Path, shown: &[String]) -> Result<()> {
    let (entries, trusted) = present(server, nettle_file).await?;
    let same = entries.len() == shown.len() && entries.iter().all(|e| shown.contains(&e.key.fingerprint));
    if !same {
        return Err(error(Code::HostKeyChanged, "The server now shows another key than the one you compared, so nothing was saved. Someone may be intercepting the connection. Try again later, and compare the key again."));
    }
    if trusted {
        return Ok(());
    }
    append(nettle_file, &entries).map_err(|e| other(format!("Could not save the key in {}: {e}", nettle_file.display())))
}

fn append(file: &Path, entries: &[Entry]) -> std::io::Result<()> {
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let old = match std::fs::read(file) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        read => read?,
    };
    // Someone may have edited the file and left out the last line break.
    let mut text = if old.is_empty() || old.ends_with(b"\n") { String::new() } else { "\n".into() };
    entries.iter().for_each(|e| text += &format!("{}\n", e.line));
    std::fs::OpenOptions::new().create(true).append(true).open(file)?.write_all(text.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    const GITHUB: &str = "github.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";

    #[test]
    fn computes_the_fingerprint_that_github_publishes() {
        let entry = parse(GITHUB).unwrap();
        assert_eq!(entry.key, HostKey { key_type: "ED25519".into(), fingerprint: "SHA256:+DiY3wvvV6TuJJhbpZisF/zLDA0zPMSvHdkr4UvCOqU".into() });
        assert_eq!((entry.host.as_str(), entry.line.as_str()), ("github.com", GITHUB));
        for bad in ["", "github.com", "github.com ssh-ed25519", "github.com ssh-ed25519 !!"] {
            assert!(parse(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn appends_without_damaging_what_is_there() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("Nettle").join("known_hosts");
        let entry = || vec![parse(GITHUB).unwrap()];
        append(&file, &entry()).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("{GITHUB}\n"));
        std::fs::write(&file, "old line").unwrap();
        append(&file, &entry()).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), format!("old line\n{GITHUB}\n"));
    }
}
