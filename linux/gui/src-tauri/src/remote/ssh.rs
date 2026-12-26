// SPDX-License-Identifier: GPL-3.0-or-later

//! Linux servers: runs the SSH client of the system, which starts `nettle bridge` on the server.

use std::net::Ipv6Addr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::watch;
use tokio::time::{sleep, timeout};

use super::lines::{greeting, Lines, NUDGE};
use super::{clean_name, clean_text, error, lock, other, Code, RemoteError, RemoteHello, Result, ServerInput};

const GREETING_TIME: Duration = Duration::from_secs(20);
const MAX_STDERR: usize = 32 * 1024;

/// Checks every field before it can reach a command line. Nothing may look like an SSH option.
pub fn validate(input: ServerInput) -> Result<ServerInput> {
    let host = input.host.trim();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let plain = |s: &str, extra: &str| s.chars().all(|c| c.is_ascii_alphanumeric() || extra.contains(c));
    if host.is_empty() {
        return Err(other("Enter the address of the server."));
    }
    if host.contains('@') {
        return Err(other("Enter only the address here. The user name has its own field."));
    }
    if host.contains(':') {
        let (address, zone) = host.split_once('%').unwrap_or((host, ""));
        if address.parse::<Ipv6Addr>().is_err() || zone.starts_with('-') || !plain(zone, "._-") {
            return Err(other("Enter only the address here. The port has its own field."));
        }
    } else if host.starts_with('-') || host.len() > 253 || !plain(host, "._-") {
        return Err(other("The address may only have letters, digits, dots, hyphens and underscores."));
    }
    let user = input.user.trim();
    if user.starts_with('-') || user.ends_with('\\') || user.len() > 128 || !plain(user, "._-+@\\") {
        return Err(other("The user name has characters that SSH does not allow."));
    }
    if input.port.is_some_and(|p| !(1..=65535).contains(&p)) {
        return Err(other("The port must be between 1 and 65535."));
    }
    // Copying a path from a terminal or file manager can add quotes. Only a shell knows `~`.
    let key = input.identity_file.as_deref().map(|k| k.trim().trim_matches(['"', '\''])).filter(|k| !k.is_empty());
    let key = key.map(|k| match (k.strip_prefix("~/"), home().as_deref().and_then(Path::to_str)) {
        (Some(rest), Some(home)) => format!("{}/{rest}", home.trim_end_matches('/')),
        _ => k.to_string(),
    });
    if let Some(key) = key.as_deref() {
        if key.contains(|c: char| c.is_control() || c == '"') || !Path::new(key).is_absolute() {
            return Err(other("Enter the full path of the key file, for example ~/.ssh/id_ed25519."));
        }
        if key.contains('%') || key.contains("${") {
            return Err(other("SSH cannot use a key file whose path has % or ${ in it. Move or rename the file."));
        }
        if key.to_lowercase().ends_with(".pub") {
            return Err(other("This is the public half of the key. Choose the file without .pub."));
        }
        if !Path::new(key).is_file() {
            return Err(other(format!("There is no key file at {key}.")));
        }
    }
    Ok(ServerInput {
        name: clean_name(&input.name, host),
        host: host.into(),
        user: user.into(),
        port: input.port,
        identity_file: key,
        view_only: input.view_only,
    })
}

pub fn program() -> Result<PathBuf> {
    // Never from PATH, where another program could stand in for it.
    let ssh = PathBuf::from("/usr/bin/ssh");
    if ssh.is_file() {
        return Ok(ssh);
    }
    Err(error(Code::SshMissing, "The SSH client is not installed on this PC. Install the package openssh-client, or openssh-clients on Fedora, then try again."))
}

pub fn home() -> Option<PathBuf> {
    std::env::var_os("HOME").map(PathBuf::from).filter(|p| p.is_absolute())
}

/// A list of files for `UserKnownHostsFile`. SSH splits it at spaces and treats `\`, `"` and `%` specially.
pub fn known_hosts_option(files: &[&Path], include_user: bool) -> String {
    let quoted = files.iter().map(|f| format!("\"{}\"", f.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"").replace('%', "%%")));
    let files: Vec<_> = quoted.chain(include_user.then(|| "~/.ssh/known_hosts".to_string())).collect();
    format!("UserKnownHostsFile={}", files.join(" "))
}

/// The options that every run of SSH needs. The command line wins over the user's SSH settings.
pub fn base_args(server: &ServerInput) -> Vec<String> {
    let mut args = vec!["-T".to_string(), "-x".to_string()];
    for option in [
        "BatchMode=yes",
        "ConnectTimeout=10",
        "ServerAliveInterval=15",
        "ServerAliveCountMax=3",
        "ForwardAgent=no",
        "ClearAllForwardings=yes",
        "PermitLocalCommand=no",
        "RemoteCommand=none",
        "UpdateHostKeys=no",
        "CheckHostIP=no",
        "LogLevel=INFO",
    ] {
        args.extend(["-o".into(), option.into()]);
    }
    if let Some(port) = server.port {
        args.extend(["-p".into(), port.to_string()]);
    }
    if !server.user.is_empty() {
        args.extend(["-l".into(), server.user.clone()]);
    }
    args
}

fn bridge_args(server: &ServerInput, known_hosts: &Path) -> Vec<String> {
    let mut args = base_args(server);
    args.extend(["-o".into(), "StrictHostKeyChecking=yes".into(), "-o".into(), known_hosts_option(&[known_hosts], true)]);
    if let Some(key) = &server.identity_file {
        args.extend(["-i".into(), key.clone(), "-o".into(), "IdentitiesOnly=yes".into()]);
    }
    let command = if server.view_only { "nettle bridge --read-only" } else { "nettle bridge" };
    args.extend(["--".into(), server.host.clone(), command.into()]);
    args
}

pub fn command(args: &[String]) -> Result<Command> {
    let mut command = system_command(&program()?);
    command.args(args).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    command.kill_on_drop(true);
    Ok(command)
}

/// A program of the system. An AppImage points to its own libraries, which do not fit it.
/// The messages must be in English, because `explain` reads them.
pub fn system_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    command.env_remove("LD_LIBRARY_PATH").env_remove("LD_PRELOAD").env("LC_ALL", "C");
    command
}

pub fn not_started(e: std::io::Error) -> RemoteError {
    other(format!("The SSH client could not be started: {e}"))
}

/// Keeps the end of what SSH prints, where the reason for a failure is.
async fn collect(mut input: impl AsyncRead + Unpin, output: Arc<Mutex<Vec<u8>>>) {
    let mut part = [0u8; 4096];
    while let Ok(n @ 1..) = input.read(&mut part).await {
        let mut output = lock(&output);
        output.extend_from_slice(&part[..n]);
        let extra = output.len().saturating_sub(MAX_STDERR);
        output.drain(..extra);
    }
}

pub struct Session {
    lines: Lines,
    end: watch::Receiver<Option<RemoteError>>,
    task: tokio::task::AbortHandle,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.close();
    }
}

pub async fn connect(server: &ServerInput, known_hosts: &Path) -> Result<(Session, RemoteHello)> {
    if let Some(key) = server.identity_file.as_ref().filter(|k| !Path::new(k).is_file()) {
        return Err(error(Code::AuthFailed, format!("There is no key file at {key} any more. Choose it again in the settings of this server.")));
    }
    let mut child = command(&bridge_args(server, known_hosts))?.spawn().map_err(not_started)?;
    let (Some(mut stdin), Some(stdout), Some(stderr)) = (child.stdin.take(), child.stdout.take(), child.stderr.take()) else {
        return Err(other("The SSH client could not be started."));
    };
    let messages = Arc::new(Mutex::new(Vec::new()));
    let collecting = tokio::spawn(collect(stderr, Arc::clone(&messages)));
    let mut stdout = BufReader::new(stdout);
    let greeted = {
        let mut greeted = std::pin::pin!(timeout(GREETING_TIME, greeting(&mut stdout)));
        loop {
            tokio::select! {
                greeted = &mut greeted => break greeted,
                () = sleep(Duration::from_secs(1)) => { let _ = stdin.write_all(NUDGE).await; }
            }
        }
    };
    let hello = match greeted {
        Ok(Some(hello)) => hello?,
        Ok(None) => {
            drop(stdin);
            return Err(ended(child, collecting, &messages, server).await);
        }
        Err(_) => return Err(error(Code::Unreachable, format!("{} did not answer in time. Try again.", server.host))),
    };
    // Warnings from logging in say nothing about why the connection ends later.
    lock(&messages).clear();
    let (lines, run) = Lines::start(stdout, stdin);
    let (ending, end) = watch::channel(None);
    let server = server.clone();
    let task = tokio::spawn(async move {
        run.await;
        let reason = ended(child, collecting, &messages, &server).await;
        ending.send_replace(Some(reason));
    });
    Ok((Session { lines, end, task: task.abort_handle() }, hello))
}

/// Finds out why SSH ended.
async fn ended(mut child: Child, collecting: tokio::task::JoinHandle<()>, messages: &Mutex<Vec<u8>>, server: &ServerInput) -> RemoteError {
    let exit = match timeout(Duration::from_secs(3), child.wait()).await {
        Ok(status) => status.ok().and_then(|s| s.code()),
        Err(_) => { let _ = child.start_kill(); None }
    };
    let _ = timeout(Duration::from_secs(1), collecting).await;
    let text = String::from_utf8_lossy(&lock(messages)).into_owned();
    explain(&text, exit, server)
}

impl Session {
    /// Drops the process handle, which ends SSH.
    pub fn close(&self) {
        self.task.abort();
    }

    pub async fn ask(&self, request: &Value) -> Result<Value> {
        self.lines.ask(request).await.map_err(super::lines::Failed::explain)
    }

    /// Waits until the connection ends and says why.
    pub async fn closed(&self) -> RemoteError {
        let mut end = self.end.clone();
        let reason = end.wait_for(Option::is_some).await.ok().and_then(|r| r.clone());
        reason.unwrap_or_else(|| error(Code::Unreachable, "The connection to the server was lost."))
    }
}

/// An error that `nettle` gave, before the greeting or as an answer.
fn service_error(text: &str, user: &str) -> Option<RemoteError> {
    if text.contains("not allowed to see traffic data") {
        let user = if user.is_empty() { "$USER" } else { user };
        return Some(error(Code::NoPermission, format!(
            "This user may not see Nettle's data on the server. Run this on the server, then connect again:\nsudo groupadd -f nettle && sudo usermod -aG nettle {user} && sudo systemctl restart nettled"
        )));
    }
    text.contains("service is not running").then(|| {
        error(Code::NotRunning, "Nettle is installed on the server, but its service is not running. Start it on the server:\nsudo systemctl start nettled")
    })
}

pub fn refused(text: String) -> RemoteError {
    service_error(&text, "").unwrap_or_else(|| other(text))
}

/// SSH prints a backslash in a path twice, and each byte outside ASCII as `\ooo` in octal.
fn unescape(text: &str) -> String {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let Some((&first, after)) = rest.split_first() {
        let octal = after.get(..3).filter(|d| first == b'\\' && d.iter().all(|b| (b'0'..=b'7').contains(b)));
        let byte = octal.and_then(|d| u8::from_str_radix(std::str::from_utf8(d).ok()?, 8).ok());
        let used = match byte {
            Some(_) => 4,
            None if first == b'\\' && after.first() == Some(&b'\\') => 2,
            None => 1,
        };
        bytes.push(byte.unwrap_or(first));
        rest = &rest[used..];
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Turns what SSH printed into a short reason and what to do about it.
pub fn explain(stderr: &str, exit: Option<i32>, server: &ServerInput) -> RemoteError {
    let stderr = &unescape(stderr);
    let text = stderr.to_lowercase();
    let has = |parts: &[&str]| parts.iter().any(|p| text.contains(p));
    let host = &server.host;
    if has(&["remote host identification has changed", "revoked host key", "host key has been revoked"]) {
        return key_changed(stderr);
    }
    if has(&["host key verification failed", "host key is known for"]) {
        return error(Code::HostKeyUnknown, format!("Nettle does not know the identity key of {host} yet. Compare it with the key on the server before you trust it."));
    }
    // SSH itself ends with 255. A program on the server can say "Permission denied" too.
    if has(&["permission denied (", "too many authentication failures", "no supported authentication methods"]) && exit != Some(126) {
        return login_failed(stderr, server);
    }
    if let Some(error) = service_error(&text, &server.user) {
        return error;
    }
    if has(&["unrecognized subcommand", "unexpected argument"]) {
        return error(Code::Outdated, format!("The Nettle on {host} is too old for this. Update it on the server, then connect again."));
    }
    if exit == Some(127) || has(&["nettle: command not found", "nettle: not found", "command not found: nettle", "unknown command: nettle", "'nettle' is not recognized"]) {
        return error(Code::NotInstalled, format!("The login to {host} works, but Nettle is not installed there. Install Nettle for Linux on the server, then connect again."));
    }
    let reason = if has(&["could not resolve hostname"]) {
        format!("This PC could not find a computer called {host}. Check the address.")
    } else if has(&["connection refused"]) {
        format!("{host} refused the connection. Check that SSH is running on the server and that the port is right.")
    } else if has(&["not responding", "client_loop", "broken pipe", "closed by remote host"]) {
        format!("The connection to {host} was lost.")
    } else if has(&["timed out"]) {
        format!("{host} did not answer. Check that the server is on, and that its firewall or cloud network rules allow SSH from this PC.")
    } else if has(&["no route to host", "network is unreachable", "network unreachable"]) {
        format!("This PC has no network path to {host}. Check the network or VPN.")
    } else if has(&["connection reset", "connection closed", "kex_exchange_identification"]) {
        format!("{host} closed the connection before the login. Its SSH settings or a tool such as fail2ban may be blocking this PC.")
    } else {
        let last = stderr.lines().rev().map(clean_text).find(|l| !l.is_empty());
        return match last {
            Some(last) => other(format!("The connection to {host} failed. SSH said: {last}")),
            // For example when the server restarts or Nettle is updated on it.
            None => error(Code::Unreachable, format!("{host} ended the connection.")),
        };
    };
    error(Code::Unreachable, reason)
}

/// Never offers to accept the new key: only the user can decide that, outside the app.
fn key_changed(stderr: &str) -> RemoteError {
    let mut message = "The identity key of this server is not the one saved earlier. That happens when a server is reinstalled, but it can also mean that someone is intercepting the connection. Ask the person who runs the server. ".to_string();
    // `Offending ED25519 key in /home/you/.ssh/known_hosts:5` and
    // `Host key for [example.com]:2222 has changed and you have requested strict checking.`
    let file = stderr.lines().filter(|l| l.starts_with("Offending ")).find_map(|l| l.split_once(" key in ")?.1.trim().rsplit_once(':'));
    let name = stderr.lines().find_map(|l| l.strip_prefix("Host key for ")?.split_once(" has changed"));
    match (file, name) {
        (Some((file, _)), Some((name, _))) if is_shell_safe(file) && is_shell_safe(name) => {
            message += &format!("If the change is expected, remove the old key in a terminal, then connect again:\nssh-keygen -R \"{name}\" -f \"{file}\"");
        }
        _ => message += "If the change is expected, remove the line of this server from your known_hosts file, then connect again.",
    }
    error(Code::HostKeyChanged, message)
}

/// Whether text can stand between double quotes in a command that the user is asked to run.
fn is_shell_safe(text: &str) -> bool {
    !text.is_empty() && !text.contains(|c: char| c.is_control() || matches!(c, '"' | '$' | '`' | '\\' | '!'))
}

fn login_failed(stderr: &str, server: &ServerInput) -> RemoteError {
    let lower = stderr.to_lowercase();
    let message = if lower.contains("unprotected private key file") || lower.contains("bad permissions") {
        // `Load key "/home/you/key": bad permissions`
        let named = stderr.lines().find_map(|l| l.strip_prefix("Load key \"")?.split_once("\": bad permissions"));
        let path = named.map(|n| n.0).or(server.identity_file.as_deref()).unwrap_or_default();
        let intro = "Other users of this PC can read this key file, so SSH does not use it.";
        if is_shell_safe(path) {
            format!("{intro} In a terminal run:\nchmod 600 \"{path}\"")
        } else {
            format!("{intro} Change its permissions so that only you can read it.")
        }
    } else if lower.contains("invalid format") || lower.contains("error in libcrypto") {
        "SSH cannot read this key file. A PuTTY key (.ppk) must first be converted to an OpenSSH key with PuTTYgen.".into()
    } else if lower.contains("too many authentication failures") {
        "The server stopped the login after too many keys. Choose the key file for this server in its settings.".into()
    } else {
        let whose = if server.user.is_empty() { "the user name".to_string() } else { format!("the user name \"{}\"", server.user) };
        let key = if server.identity_file.is_some() { "this key" } else { "any of your SSH keys" };
        format!("{} did not accept {key}. Check {whose}, and that the public key is in ~/.ssh/authorized_keys on the server. Nettle does not ask for passwords: if the key has a passphrase, add it to your SSH agent with ssh-add first.", server.host)
    };
    error(Code::AuthFailed, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(host: &str) -> ServerInput {
        ServerInput { name: String::new(), host: host.into(), user: String::new(), port: None, identity_file: None, view_only: false }
    }

    fn known_hosts() -> &'static Path {
        Path::new("/home/two words/.config/Nettle/known_hosts")
    }

    #[test]
    fn builds_the_whole_command_line() {
        let full = ServerInput { user: "ubuntu".into(), port: Some(2222), identity_file: Some("/home/two words/.ssh/id".into()), view_only: true, ..server("example.com") };
        let args = bridge_args(&full, known_hosts());
        let tail = [
            "-p", "2222", "-l", "ubuntu", "-o", "StrictHostKeyChecking=yes", "-o",
            r#"UserKnownHostsFile="/home/two words/.config/Nettle/known_hosts" ~/.ssh/known_hosts"#,
            "-i", "/home/two words/.ssh/id", "-o", "IdentitiesOnly=yes", "--", "example.com", "nettle bridge --read-only",
        ];
        assert_eq!(args[args.len() - tail.len()..], tail);
        assert_eq!(args[0], "-T");
        for option in ["BatchMode=yes", "ConnectTimeout=10", "ServerAliveInterval=15", "ServerAliveCountMax=3", "ForwardAgent=no", "ClearAllForwardings=yes", "PermitLocalCommand=no"] {
            let at = args.iter().position(|a| a == option).unwrap();
            assert_eq!(args[at - 1], "-o", "{option}");
        }

        let plain = bridge_args(&server("web"), known_hosts());
        assert_eq!(plain[plain.len() - 3..], ["--", "web", "nettle bridge"]);
        assert!(!plain.iter().any(|a| ["-p", "-l", "-i", "IdentitiesOnly=yes"].contains(&a.as_str())));
    }

    #[test]
    fn accepts_the_addresses_people_use() {
        for (host, used) in [
            ("example.com", "example.com"),
            (" 10.0.0.5 ", "10.0.0.5"),
            ("my_alias-2", "my_alias-2"),
            ("2001:db8::1", "2001:db8::1"),
            ("[2001:db8::1]", "2001:db8::1"),
            ("fe80::1%12", "fe80::1%12"),
            ("fe80::1%br-lan.10", "fe80::1%br-lan.10"),
        ] {
            let checked = validate(server(host)).unwrap();
            assert_eq!((checked.host.as_str(), checked.name.as_str()), (used, used), "{host}");
        }
        for user in ["root", "first.last", r"CORP\anna", "anna@corp.example"] {
            assert!(validate(ServerInput { user: user.into(), ..server("web") }).is_ok(), "{user}");
        }
    }

    #[test]
    fn refuses_anything_that_could_become_an_option_or_a_command() {
        for host in [
            "", " ", "-oProxyCommand=calc", "--", "a b", "a\tb", "a\nb", "a\0b", "a\"b", "a'b", "a;b", "a|b", "a&b", "$(calc)", "`calc`", "a/b", r"a\b",
            "user@web", "web:22", "[web]:22", "::1%-oX", "::1% x", "%h", "wéb", "a\u{2010}b",
        ] {
            assert!(validate(server(host)).is_err(), "{host:?}");
        }
        for user in ["-oProxyCommand=calc", "a b", "a\nb", "a\"b", "a'b", "a;b", "$(id)", "a%b", "a\\"] {
            assert!(validate(ServerInput { user: user.into(), ..server("web") }).is_err(), "{user:?}");
        }
        for port in [-1, 0, 65_536, i64::MAX] {
            assert!(validate(ServerInput { port: Some(port), ..server("web") }).is_err(), "{port}");
        }
    }

    #[test]
    fn takes_only_key_files_that_ssh_can_use() {
        let dir = tempfile::Builder::new().prefix("two words ").tempdir().unwrap();
        let key = dir.path().join("id");
        std::fs::write(&key, "").unwrap();
        std::fs::write(dir.path().join("id.pub"), "").unwrap();
        let check = |path: &str| validate(ServerInput { identity_file: Some(path.into()), ..server("web") }).map(|s| s.identity_file);
        let path = key.to_str().unwrap();
        assert_eq!(check(path).unwrap().as_deref(), Some(path));
        assert_eq!(check(&format!("\"{path}\"")).unwrap().as_deref(), Some(path));
        assert_eq!(check("  ").unwrap(), None);
        for bad in ["id", "-oProxyCommand=calc", "/no such/file", &format!("{path}.pub"), &format!("{path}\n"), "/a%b", "/a${b}", "/a\0b", "~other/key"] {
            // A line break at the end is only trimmed.
            assert_eq!(check(bad).is_ok(), bad.trim() == path, "{bad:?}");
        }
    }

    #[test]
    fn explains_what_ssh_prints() {
        let full = ServerInput { user: "anna".into(), identity_file: Some("/keys/web".into()), ..server("web") };
        let denied = "anna@web: Permission denied (publickey,password).\r\n";
        let ignored = format!("WARNING: UNPROTECTED PRIVATE KEY FILE!\r\nLoad key \"/keys/web\": bad permissions\r\n{denied}");
        // As SSH really prints /keys/aé.
        let escaped = ignored.replace("/keys/web", r"/keys/a\303\251");
        let broken = format!("Load key \"/keys/web\": invalid format\r\n{denied}");
        for (text, exit, code, part) in [
            (denied, 255, Code::AuthFailed, "authorized_keys"),
            (&ignored, 255, Code::AuthFailed, "chmod 600 \"/keys/web\""),
            (&escaped, 255, Code::AuthFailed, "chmod 600 \"/keys/aé\""),
            (&broken, 255, Code::AuthFailed, "PuTTYgen"),
            ("Received disconnect from 1.2.3.4 port 22:2: Too many authentication failures\r\n", 255, Code::AuthFailed, "too many keys"),
            ("No ED25519 host key is known for web and you have requested strict checking.\r\nHost key verification failed.\r\n", 255, Code::HostKeyUnknown, "does not know"),
            ("ssh: Could not resolve hostname web: No such host is known. \r\n", 255, Code::Unreachable, "could not find"),
            ("ssh: connect to host web port 22: Connection refused\r\n", 255, Code::Unreachable, "refused"),
            ("banner exchange: Connection to UNKNOWN port -1: Connection refused\r\n", 255, Code::Unreachable, "refused"),
            ("ssh: connect to host web port 22: Connection timed out\r\n", 255, Code::Unreachable, "firewall"),
            ("Timeout, server web not responding.\r\n", 255, Code::Unreachable, "lost"),
            ("client_loop: send disconnect: Connection reset\r\n", 255, Code::Unreachable, "lost"),
            ("kex_exchange_identification: read: Connection reset\r\n", 255, Code::Unreachable, "before the login"),
            ("bash: line 1: nettle: command not found\n", 127, Code::NotInstalled, "Install Nettle"),
            ("sh: 1: nettle: not found\n", 127, Code::NotInstalled, "Install Nettle"),
            ("error: unrecognized subcommand 'bridge'\n\nUsage: nettle <COMMAND>\n", 2, Code::Outdated, "too old"),
            ("bash: warning: setlocale: cannot change locale\nnettle: You are not allowed to see traffic data. Use sudo, or join the `nettle` group.\n", 1, Code::NoPermission, "sudo usermod -aG nettle anna"),
            ("nettle: The Nettle service is not running. Start it with: sudo systemctl start nettled\n", 1, Code::NotRunning, "systemctl start nettled"),
            ("bash: line 1: /usr/bin/nettle: Permission denied\n", 126, Code::Other, "SSH said: bash: line 1"),
            ("", 0, Code::Unreachable, "ended the connection"),
        ] {
            let error = explain(text, Some(exit), &full);
            assert_eq!(error.code, code, "{text}");
            assert!(error.message.contains(part), "{text}\n{}", error.message);
        }
        assert!(explain("nettle: You are not allowed to see traffic data.", Some(1), &server("web")).message.contains("nettle $USER &&"));
    }

    #[test]
    fn a_changed_key_explains_the_danger_and_how_to_remove_it_by_hand() {
        let changed = |file: &str| explain(&format!(
            "@    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @\r\nAdd correct host key in /a to get rid of this message.\r\nOffending ED25519 key in {file}:3\r\nHost key for [web]:2222 has changed and you have requested strict checking.\r\nHost key verification failed.\r\n"
        ), Some(255), &server("web"));
        let error = changed("/home/two words/.ssh/known_hosts");
        assert_eq!(error.code, Code::HostKeyChanged);
        assert!(error.message.contains("intercepting"));
        assert!(error.message.ends_with(r#"ssh-keygen -R "[web]:2222" -f "/home/two words/.ssh/known_hosts""#), "{}", error.message);
        // Never put text into a command that could do more than name a file.
        for bad in ["/$(calc)", "/`calc`", "/calc\\", "/calc!!", "/calc\";calc"] {
            assert!(!changed(bad).message.contains("calc"), "{bad}");
        }
    }

    #[test]
    fn errors_of_single_requests_keep_their_text() {
        assert_eq!(refused("sshd is protected.".into()), other("sshd is protected."));
        assert_eq!(refused("The Nettle service is not running. Start it".into()).code, Code::NotRunning);
    }

    /// Plays every case with the real `ssh` against test servers with different host keys on
    /// 127.0.0.1, ports 2234 (which must stop within a minute) and 2235. The user name picks the case.
    /// `NETTLE_TEST_KEY` is a key file that only this user can read.
    #[tokio::test]
    #[ignore = "needs the test servers"]
    async fn works_with_the_real_ssh() {
        use super::super::host_keys;
        let key = std::env::var("NETTLE_TEST_KEY").unwrap();
        let dir = tempfile::Builder::new().prefix("two words ").tempdir().unwrap();
        let known = dir.path().join("known_hosts");
        let as_user = |user: &str| validate(ServerInput { user: user.into(), port: Some(2234), identity_file: Some(key.clone()), ..server("127.0.0.1") }).unwrap();
        let failure = async |server: ServerInput, case: &str| {
            let error = connect(&server, &known).await.err().unwrap();
            println!("--- {case}: {:?}\n{}", error.code, error.message);
            error
        };
        let member = as_user("member");

        assert_eq!(failure(member.clone(), "unknown server").await.code, Code::HostKeyUnknown);
        let shown = host_keys::read(&member, &known).await.unwrap();
        println!("shown: {shown:?}");
        assert!(host_keys::trust(&member, &known, &["SHA256:wrong".into()]).await.is_err() && !known.exists());
        host_keys::trust(&member, &known, &[shown[0].fingerprint.clone()]).await.unwrap();
        // Known now, so reading and trusting again changes nothing.
        let saved = std::fs::read_to_string(&known).unwrap();
        assert_eq!(host_keys::read(&member, &known).await.unwrap(), shown);
        host_keys::trust(&member, &known, &[shown[0].fingerprint.clone()]).await.unwrap();
        assert_eq!(std::fs::read_to_string(&known).unwrap(), saved);

        for (user, code) in [("outsider", Code::NoPermission), ("stopped", Code::NotRunning), ("missing", Code::NotInstalled), ("old", Code::Outdated), ("nokey", Code::AuthFailed)] {
            assert_eq!(failure(as_user(user), user).await.code, code);
        }
        let nothing_there = ServerInput { port: Some(2239), ..member.clone() };
        assert_eq!(failure(nothing_there, "nothing listens").await.code, Code::Unreachable);

        let (session, hello) = connect(&member, &known).await.unwrap();
        println!("--- member: {hello:?}");
        assert!(hello.can_control);
        let ask = |cmd: Value| { let session = &session; async move { session.ask(&cmd).await } };
        // The slow answer must not hold up the others.
        let (usage, live, apps) = tokio::join!(
            ask(serde_json::json!({ "cmd": "usage", "app": null, "days": 7 })), ask(serde_json::json!({ "cmd": "live" })), ask(serde_json::json!({ "cmd": "apps" })),
        );
        assert_eq!(usage.unwrap()["by_day"].as_array().unwrap().len(), 7);
        assert!(live.unwrap()["ts"].is_i64() && apps.unwrap()["apps"].is_array());
        let block = serde_json::json!({ "cmd": "block", "app": "/usr/sbin/nginx", "directions": ["in", "out"], "seconds": 60 });
        assert_eq!(ask(block.clone()).await.unwrap()["app"], "nginx");

        let (viewer, hello) = connect(&ServerInput { view_only: true, ..member.clone() }, &known).await.unwrap();
        assert!(!hello.can_control);
        assert_eq!(viewer.ask(&block).await.unwrap_err().message, super::super::VIEW_ONLY);

        let lost = timeout(Duration::from_secs(60), session.closed()).await.unwrap();
        println!("--- server went away: {:?}\n{}", lost.code, lost.message);
        assert_eq!(lost.code, Code::Unreachable);
        assert_eq!(session.ask(&block).await.unwrap_err().code, Code::Unreachable);

        // As if the other server had this address before.
        let member = ServerInput { port: Some(2235), ..member };
        let saved = saved.replace(":2234 ", ":2235 ");
        std::fs::write(&known, &saved).unwrap();
        assert_eq!(failure(member.clone(), "changed key").await.code, Code::HostKeyChanged);
        assert_eq!(host_keys::read(&member, &known).await.unwrap_err().code, Code::HostKeyChanged);
        assert_eq!(host_keys::trust(&member, &known, &[shown[0].fingerprint.clone()]).await.unwrap_err().code, Code::HostKeyChanged);
        assert_eq!(std::fs::read_to_string(&known).unwrap(), saved);
        // Known with another type of key only.
        std::fs::write(&known, "[127.0.0.1]:2235 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfU=\n").unwrap();
        let other_type = host_keys::read(&member, &known).await;
        println!("--- another type of key: {other_type:?}");
        assert_eq!(other_type.unwrap_err().code, Code::HostKeyChanged);
    }
}
