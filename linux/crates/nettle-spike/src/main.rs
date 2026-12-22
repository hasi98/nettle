// SPDX-License-Identifier: GPL-3.0-or-later

//! Stage 2 prototype: proves that one executable's traffic can be counted, blocked, and limited
//! without touching any other program. Uses loopback only. Needs root.

use std::fs::File;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use libbpf_rs::{Link, MapCore, MapFlags, Object, ObjectBuilder};

type Res<T> = Result<T, Box<dyn std::error::Error>>;
const PROGRAM: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/spike.bpf.o"));
const MB: u64 = 1024 * 1024;

struct Nettle {
    object: Object,
    // The kernel detaches the programs when these close, including after a crash.
    _links: Vec<Link>,
}

/// Kernel key for an executable: inode, then device in the kernel's own encoding.
fn app_key(path: &Path) -> Res<Vec<u8>> {
    let meta = path.metadata()?;
    let dev = (libc::major(meta.dev()) << 20) | libc::minor(meta.dev());
    let mut key = meta.ino().to_ne_bytes().to_vec();
    key.extend(dev.to_ne_bytes());
    key.extend([0; 4]);
    Ok(key)
}

impl Nettle {
    fn attach() -> Res<Self> {
        let cgroup = File::open("/sys/fs/cgroup")?;
        let mut object = ObjectBuilder::default().open_memory(&PROGRAM.to_vec())?.load()?;
        let mut links = Vec::new();
        for program in object.progs_mut() {
            links.push(program.attach_cgroup(cgroup.as_raw_fd())?);
        }
        Ok(Self { object, _links: links })
    }

    fn map(&self, name: &str) -> impl MapCore + '_ {
        self.object.maps().find(|m| m.name().to_str() == Some(name)).expect("map exists")
    }

    /// Returns (received, sent, dropped packets).
    fn stats(&self, app: &Path) -> Res<(u64, u64, u64)> {
        let Some(raw) = self.map("stats").lookup(&app_key(app)?, MapFlags::ANY)? else {
            return Ok((0, 0, 0));
        };
        let at = |i: usize| u64::from_ne_bytes(raw[i * 8..i * 8 + 8].try_into().unwrap());
        Ok((at(0), at(1), at(2)))
    }

    fn rule(&self, app: &Path, block: bool, down: u64, up: u64) -> Res<()> {
        let value: Vec<u8> = [u64::from(block), down, up].iter().flat_map(|v| v.to_ne_bytes()).collect();
        Ok(self.map("rules").update(&app_key(app)?, &value, MapFlags::ANY)?)
    }

    fn clear(&self, app: &Path) -> Res<()> {
        Ok(self.map("rules").delete(&app_key(app)?)?)
    }
}

/// Serves one request per connection: 'd' streams data to the client, 'u' reads until it stops.
fn serve(listener: TcpListener) {
    for stream in listener.incoming().flatten() {
        std::thread::spawn(move || {
            let mut stream = stream;
            let mut mode = [0u8; 1];
            if stream.read_exact(&mut mode).is_err() {
                return;
            }
            let mut buf = vec![0u8; 16 * 1024];
            if mode[0] == b'd' {
                while stream.write_all(&buf).is_ok() {}
            } else {
                while matches!(stream.read(&mut buf), Ok(n) if n > 0) {}
            }
        });
    }
}

/// `client <d|u> <address> <max bytes> <max milliseconds>` prints the bytes moved.
fn client(args: &[String]) -> Res<()> {
    let address: SocketAddr = args[1].parse()?;
    let (max, limit) = (args[2].parse::<u64>()?, Duration::from_millis(args[3].parse()?));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(2))?;
    stream.set_read_timeout(Some(Duration::from_millis(500)))?;
    stream.set_write_timeout(Some(Duration::from_millis(500)))?;
    stream.write_all(args[0].as_bytes())?;
    let (start, mut total, mut buf) = (Instant::now(), 0u64, vec![0u8; 16 * 1024]);
    while total < max && start.elapsed() < limit {
        let moved = if args[0] == "d" { stream.read(&mut buf) } else { stream.write(&buf) };
        match moved {
            Ok(0) => break,
            Ok(n) => total += n as u64,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock) => {}
            Err(e) => return Err(e.into()),
        }
    }
    println!("{total}");
    Ok(())
}

fn spawn(app: &Path, mode: &str, address: &str, max: u64, millis: u64) -> Res<Child> {
    Ok(Command::new(app)
        .args(["client", mode, address, &max.to_string(), &millis.to_string()])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?)
}

/// Bytes moved, or `None` if the client could not connect.
fn finish(child: Child) -> Res<Option<u64>> {
    let out = child.wait_with_output()?;
    Ok(if out.status.success() { Some(String::from_utf8(out.stdout)?.trim().parse()?) } else { None })
}

fn transfer(app: &Path, mode: &str, address: &str, max: u64, millis: u64) -> Res<Option<u64>> {
    finish(spawn(app, mode, address, max, millis)?)
}

struct Report(bool);
impl Report {
    fn check(&mut self, name: &str, ok: bool, detail: String) {
        // The second form shows up on the GitHub results page.
        println!("[{}] {name}: {detail}", if ok { " ok " } else { "FAIL" });
        println!("::{}::{name}: {detail}", if ok { "notice" } else { "error" });
        self.0 &= ok;
    }
}

fn test() -> Res<bool> {
    let dir = PathBuf::from(format!("/var/tmp/nettle-spike-{}", std::process::id()));
    std::fs::create_dir(&dir)?;
    let result = run_tests(&dir);
    std::fs::remove_dir_all(&dir)?;
    result
}

fn run_tests(dir: &Path) -> Res<bool> {
    // Identical programs at two paths, so only the executable's identity tells them apart.
    let (a, b) = (dir.join("app-a"), dir.join("app-b"));
    std::fs::copy("/proc/self/exe", &a)?;
    std::fs::copy("/proc/self/exe", &b)?;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let address = listener.local_addr()?.to_string();
    std::thread::spawn(move || serve(listener));
    let mut report = Report(true);

    // Crash safety first, while nothing else is attached.
    let mut holder = Command::new("/proc/self/exe").arg("hold").arg(&a).stdout(Stdio::piped()).spawn()?;
    holder.stdout.as_mut().unwrap().read_exact(&mut [0u8; 1])?;
    let while_running = transfer(&a, "d", &address, MB, 2000)?;
    holder.kill()?;
    holder.wait()?;
    let after_crash = transfer(&a, "d", &address, MB, 2000)?;
    report.check(
        "Rules vanish if Nettle is killed",
        while_running.is_none() && after_crash.is_some_and(|n| n >= MB),
        format!("blocked before: {}, after kill: {after_crash:?} bytes", while_running.is_none()),
    );

    let nettle = Nettle::attach()?;

    let moved = transfer(&a, "d", &address, 20 * MB, 10_000)?.unwrap_or(0);
    let (rx, _, _) = nettle.stats(&a)?;
    let other = nettle.stats(&b)?;
    report.check(
        "Count one app",
        moved >= 20 * MB && rx >= moved && rx < moved * 5 / 4 && other == (0, 0, 0),
        format!("app moved {moved}, counted {rx}, other app {other:?}"),
    );

    // An already open connection must stop too.
    let open = spawn(&a, "d", &address, u64::MAX, 3500)?;
    std::thread::sleep(Duration::from_millis(1000));
    nettle.rule(&a, true, 0, 0)?;
    std::thread::sleep(Duration::from_millis(200));
    let at_block = nettle.stats(&a)?.0;
    let blocked = transfer(&a, "d", &address, MB, 2000)?;
    let allowed = transfer(&b, "d", &address, MB, 2000)?;
    let later = nettle.stats(&a)?.0;
    let _ = finish(open)?;
    report.check(
        "Block one app",
        blocked.is_none() && allowed.is_some_and(|n| n >= MB) && later == at_block,
        format!("new connection refused: {}, open connection moved {} more bytes, other app {allowed:?}", blocked.is_none(), later - at_block),
    );
    nettle.clear(&a)?;
    let unblocked = transfer(&a, "d", &address, MB, 2000)?;
    report.check("Unblock", unblocked.is_some_and(|n| n >= MB), format!("{unblocked:?} bytes"));

    // Two connections share one limit; the other app stays fast.
    const MILLIS: u64 = 6000;
    for (mode, down, up) in [("d", 2 * MB, 0), ("u", 0, 2 * MB)] {
        nettle.rule(&a, false, down, up)?;
        let before = nettle.stats(&a)?;
        let start = Instant::now();
        let clients = [spawn(&a, mode, &address, u64::MAX, MILLIS)?, spawn(&a, mode, &address, u64::MAX, MILLIS)?];
        let fast = transfer(&b, mode, &address, u64::MAX, 1000)?.unwrap_or(0);
        std::thread::sleep(Duration::from_millis(MILLIS).saturating_sub(start.elapsed()));
        let after = nettle.stats(&a)?;
        let elapsed = start.elapsed().as_secs_f64();
        for c in clients {
            let _ = finish(c)?;
        }
        let bytes = if mode == "d" { after.0 - before.0 } else { after.1 - before.1 };
        let percent = bytes as f64 / elapsed / (2 * MB) as f64 * 100.0;
        report.check(
            if mode == "d" { "Limit download" } else { "Limit upload" },
            (50.0..=115.0).contains(&percent) && fast > 20 * MB,
            format!("{percent:.0}% of the 2 MB/s limit across 2 connections, {} packets dropped; other app moved {} MB in 1s", after.2 - before.2, fast / MB),
        );
        nettle.clear(&a)?;
    }

    // Accepted connections must belong to the app that is listening.
    let mut server = Command::new(&a).arg("serve").stdout(Stdio::piped()).spawn()?;
    let mut port = [0u8; 5];
    server.stdout.as_mut().unwrap().read_exact(&mut port)?;
    let served = format!("127.0.0.1:{}", String::from_utf8(port.to_vec())?.trim());
    let before = nettle.stats(&a)?.1;
    let moved = transfer(&b, "d", &served, 5 * MB, 5000)?.unwrap_or(0);
    let sent = nettle.stats(&a)?.1 - before;
    server.kill()?;
    server.wait()?;
    report.check("Count incoming connections", moved >= 5 * MB && sent >= moved, format!("client got {moved}, server app credited {sent}"));

    Ok(report.0)
}

fn main() -> Res<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("client") if args.len() == 5 => client(&args[1..]),
        Some("serve") => {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            print!("{:5}", listener.local_addr()?.port());
            std::io::stdout().flush()?;
            serve(listener);
            Ok(())
        }
        Some("hold") if args.len() == 2 => {
            let nettle = Nettle::attach()?;
            nettle.rule(Path::new(&args[1]), true, 0, 0)?;
            print!("1");
            std::io::stdout().flush()?;
            loop {
                std::thread::park();
            }
        }
        Some("test") => {
            if !test()? {
                std::process::exit(1);
            }
            Ok(())
        }
        _ => Err("Usage: sudo nettle-spike test".into()),
    }
}
