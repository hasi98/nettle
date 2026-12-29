// SPDX-License-Identifier: GPL-3.0-or-later
// All tests use this made-up PC. None of them opens the filter platform.
use std::sync::Arc;

use super::filters::{blocks, Connection, Layer};
use super::*;

const NEW: &str = r"C:\new\tool.exe";
const NEW_DEVICE: &str = r"\device\harddiskvolume1\new\tool.exe";
const KNOWN: &str = r"C:\test.exe";
const V1: &str = r"C:\u\app-1.0.1\chat.exe";
const HOUR: i64 = 3600;

struct Fake {
    opened: usize,
    is_open: bool,
    filters: BTreeMap<u64, Filter>,
    next_id: u64,
    refuses: bool,
    is_gone: bool,
    reports: bool,
    adapters: Vec<NetAdapter>,
    date: Option<i64>,
    reads: usize,
    boot: i64,
    closed: usize,
    publisher: Option<&'static str>,
    protected: bool,
    gone: Vec<String>,
}

#[derive(Clone)]
pub struct FakePc(Arc<Mutex<Fake>>);

impl Default for FakePc {
    fn default() -> Self {
        let adapter = |luid, name: &str, likely_vpn| NetAdapter {
            luid,
            id: format!("{{{luid}}}"),
            name: name.into(),
            likely_vpn,
            up: true,
            dns: vec!["192.168.1.1".parse().unwrap()],
            ..Default::default()
        };
        Self(Arc::new(Mutex::new(Fake {
            opened: 0,
            is_open: false,
            filters: BTreeMap::new(),
            next_id: 1,
            refuses: false,
            is_gone: false,
            reports: true,
            adapters: vec![adapter(1, "Ethernet", false), adapter(2, "wg0", true)],
            date: Some(7),
            reads: 0,
            boot: now_utc_secs() - HOUR,
            closed: 0,
            publisher: None,
            protected: false,
            gone: Vec::new(),
        })))
    }
}

impl FakePc {
    pub fn protection(&self, dir: &Path) -> Protection {
        Protection::new(dir, Box::new(self.clone()), broadcast::channel(200).0)
    }
    fn pc(&self) -> MutexGuard<'_, Fake> {
        hold(&self.0)
    }
    fn blocks(&self, app: &str, remote: &str, interface: u64) -> bool {
        let filters: Vec<Filter> = self.pc().filters.values().cloned().collect();
        let connection = Connection {
            layer: Layer::ConnectV4,
            app,
            protocol: 6,
            local_port: 50_000,
            remote: remote.parse().unwrap(),
            remote_port: 443,
            interface,
            loopback: false,
        };
        blocks(&filters, &connection)
    }
    fn tries(&self, p: &Protection, app: &str, remote: &str) {
        let filter = self
            .pc()
            .filters
            .iter()
            .find(|(_, f)| f.block)
            .map(|(id, _)| *id);
        p.blocked(Blocked {
            filter: filter.unwrap_or(0),
            app: app.into(),
            remote: remote.parse().unwrap(),
            port: 443,
            protocol: 6,
        });
    }
}

struct FakeEngine(FakePc);
impl Engine for FakeEngine {
    fn change(&mut self, add: &[Filter], remove: &[u64]) -> Result<Vec<Option<u64>>, String> {
        let mut pc = self.0.pc();
        if pc.refuses || pc.is_gone {
            return Err("refused".into());
        }
        for id in remove {
            assert!(pc.filters.remove(id).is_some(), "removed twice");
        }
        let ids = add.iter().map(|f| {
            pc.next_id += 1;
            let id = pc.next_id;
            pc.filters.insert(id, f.clone());
            Some(id)
        });
        Ok(ids.collect())
    }
    fn reports_events(&mut self) -> Result<bool, String> {
        let pc = self.0.pc();
        if pc.is_gone {
            Err("gone".into())
        } else {
            Ok(pc.reports)
        }
    }
}
impl Drop for FakeEngine {
    fn drop(&mut self) {
        let mut pc = self.0.pc();
        pc.filters.clear();
        pc.is_open = false;
    }
}

impl Pc for FakePc {
    fn open(&self, _: SyncSender<Message>) -> Result<Box<dyn Engine>, String> {
        let mut pc = self.pc();
        assert!(!pc.is_open);
        (pc.opened, pc.is_open, pc.is_gone) = (pc.opened + 1, true, false);
        Ok(Box::new(FakeEngine(self.clone())))
    }
    fn adapters(&self) -> Option<Vec<NetAdapter>> {
        Some(self.pc().adapters.clone())
    }
    fn country_date(&self) -> Option<i64> {
        self.pc().date
    }
    /// CN is 1.0.0.0/8. RU is 2.0.0.0/8, and with newer data 3.0.0.0/8.
    fn country_ranges(&self, codes: &[String]) -> Result<CountryRanges, String> {
        let mut pc = self.pc();
        pc.reads += 1;
        let date = pc.date.unwrap();
        let net = |n: u32| (n << 24, n << 24 | 0xff_ffff);
        let v4 = codes.iter().filter_map(|c| match c.as_str() {
            "CN" => Some(net(1)),
            "RU" => Some(net(if date > 7 { 3 } else { 2 })),
            _ => None,
        });
        Ok(CountryRanges {
            v4: v4.collect(),
            v6: Vec::new(),
            date,
        })
    }
    fn country(&self, _: IpAddr) -> Option<String> {
        Some("CN".into())
    }
    fn host(&self, _: IpAddr) -> Option<String> {
        Some("example.com".into())
    }
    fn known_programs(&self) -> Result<Vec<(String, String)>, String> {
        let row = |path: &str| (path.to_string(), "Test App".to_string());
        Ok([KNOWN, V1, "unknown:pid:5", "System", r"C:\Test.exe"].map(row).into())
    }
    fn own_programs(&self) -> Vec<String> {
        vec![r"C:\Nettle\nettle-service.exe".into()]
    }
    fn normal_path(&self, app: &str) -> String {
        app.replace(r"\device\harddiskvolume1", "C:")
    }
    fn describe(&self, _: &str) -> (Option<String>, Option<String>) {
        (Some("New Tool".into()), self.pc().publisher.map(str::to_string))
    }
    fn exists(&self, path: &str) -> bool {
        !self.pc().gone.iter().any(|p| p == path)
    }
    fn is_protected(&self, _: &str) -> bool {
        self.pc().protected
    }
    fn boot_time(&self) -> i64 {
        self.pc().boot
    }
    fn close_connections_to(&self, _: &CountryBlocks, _: &[String]) {
        self.pc().closed += 1;
    }
    fn close_connections_of(&self, _: &str) {
        self.pc().closed += 1;
    }
}

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let name = format!("nettle-protection-{}", rand::random::<u64>());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
    fn read(&self, file: &str) -> String {
        std::fs::read_to_string(self.0.join(file)).unwrap_or_default()
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn blocked_countries(codes: &[&str]) -> CountrySettings {
    CountrySettings {
        enabled: true,
        codes: codes.iter().map(|c| c.to_string()).collect(),
        except_apps: vec![KNOWN.into()],
    }
}

#[test]
fn the_platform_is_open_only_while_something_is_on() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let p = pc.protection(&dir.0);
    p.tick(true);
    let (countries, ask, guard) = (p.countries(), p.ask(), p.guard());
    assert!(!countries.settings.enabled && ask.mode == Mode::Off && !guard.settings.enabled);
    assert_eq!((countries.error, ask.error, guard.error), (None, None, None));
    assert_eq!((guard.adapters[0].name.as_str(), guard.blocking), ("wg0", false));
    assert_eq!(pc.pc().opened, 0);

    p.set_countries(blocked_countries(&["cn", "CN"])).unwrap();
    p.set_ask(Mode::Ask).unwrap();
    p.set_guard(true, Some("wg0"), vec![], true).unwrap();
    assert!(pc.blocks(KNOWN, "9.9.9.9", 1), "not through the VPN");
    assert!(pc.blocks(NEW, "9.9.9.9", 2), "new");
    assert!(!pc.blocks(KNOWN, "1.1.1.1", 2), "known, excepted and in the VPN");
    // Each goes without the others.
    p.set_guard(false, None, vec![], true).unwrap();
    assert!(!pc.blocks(KNOWN, "9.9.9.9", 1) && pc.blocks(NEW, "9.9.9.9", 1));
    p.set_ask(Mode::Off).unwrap();
    assert!(!pc.blocks(NEW, "9.9.9.9", 1) && pc.blocks(NEW, "1.1.1.1", 1));
    let off = CountrySettings { enabled: false, ..blocked_countries(&["CN"]) };
    p.set_countries(off).unwrap();
    assert!(!pc.pc().is_open && pc.pc().filters.is_empty());

    // After a restart what was on is on again, and stopping ends it.
    p.set_countries(blocked_countries(&["CN"])).unwrap();
    drop(p);
    let p = pc.protection(&dir.0);
    assert!(!pc.pc().is_open);
    p.tick(true);
    assert!(pc.blocks(NEW, "1.1.1.1", 1));
    p.stop();
    assert!(!pc.pc().is_open);
    p.tick(true);
    assert!(!pc.pc().is_open && p.set_ask(Mode::Ask).is_err());
}

#[test]
fn a_refused_change_keeps_what_was_there() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let p = pc.protection(&dir.0);
    p.set_countries(blocked_countries(&["CN"])).unwrap();
    let before = (pc.pc().filters.clone(), dir.read("countries.json"));
    pc.pc().refuses = true;
    assert!(p.set_countries(blocked_countries(&["RU"])).unwrap_err().contains("refused"));
    assert!(p.set_ask(Mode::Ask).is_err() && p.set_guard(true, Some("{2}"), vec![], true).is_err());
    assert_eq!(before, (pc.pc().filters.clone(), dir.read("countries.json")));
    let status = p.countries();
    assert_eq!((status.settings.codes, status.ranges, status.error), (vec!["CN".to_string()], 1, None));
    assert!(p.ask().mode == Mode::Off && !p.guard().settings.enabled);
    // Turning off works even so.
    p.set_countries(CountrySettings::default()).unwrap();
    assert!(!pc.pc().is_open);
    pc.pc().refuses = false;

    for bad in [vec!["CHN"], vec!["1"], vec!["../"]] {
        assert!(p.set_countries(blocked_countries(&bad)).is_err());
    }
    let relative = CountrySettings { except_apps: vec!["a.exe".into()], ..Default::default() };
    assert!(p.set_countries(relative).is_err());
    assert!(p.set_guard(true, None, vec![], true).is_err());
}

#[test]
fn country_data_that_comes_later_or_changes() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let p = pc.protection(&dir.0);
    pc.pc().date = None;
    assert_eq!(p.set_countries(blocked_countries(&["RU"])).unwrap_err(), NO_DATA);
    assert!(!p.countries().available);
    pc.pc().date = Some(7);
    p.set_countries(blocked_countries(&["RU"])).unwrap();
    assert!(pc.blocks(NEW, "2.1.1.1", 1) && pc.pc().closed == 1);
    pc.tries(&p, NEW_DEVICE, "2.1.1.1");
    let today = serde_json::to_value(p.countries()).unwrap()["blocked_today"].clone();
    assert_eq!((&today[0]["count"], &today[0]["last_app"]), (&1.into(), &"tool.exe".into()));
    let reads = pc.pc().reads;
    p.tick(false);
    assert_eq!(pc.pc().reads, reads);
    pc.pc().date = Some(8);
    p.tick(false);
    assert!(!pc.blocks(NEW, "2.1.1.1", 1) && pc.blocks(NEW, "3.1.1.1", 1));

    // On at the start of the service, before there is any data.
    drop(p);
    pc.pc().date = None;
    let p = pc.protection(&dir.0);
    p.tick(true);
    assert_eq!(p.countries().error.as_deref(), Some(NO_DATA));
    pc.pc().date = Some(8);
    p.tick(false);
    assert_eq!(p.countries().error, None);
    assert!(pc.blocks(NEW, "3.1.1.1", 1));
}

#[test]
fn a_new_program_is_asked_about_once() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let p = pc.protection(&dir.0);
    let mut alerts = p.alert_tx.subscribe();
    let status = p.set_ask(Mode::Ask).unwrap();
    assert_eq!(status.answers.len(), 2, "a known program, whatever its letters");
    assert!(status.answers[0].allow && status.answers[0].known_before);
    assert!(!pc.blocks(KNOWN, "9.9.9.9", 1) && pc.blocks(NEW, "9.9.9.9", 1));
    assert!(p.answer(NEW, true, AnswerDuration::Always).is_err(), "nobody asked");

    for _ in 0..3 {
        pc.tries(&p, NEW_DEVICE, "9.9.9.9");
    }
    let waiting = p.ask().waiting;
    assert_eq!((waiting.len(), waiting[0].tries, waiting[0].path.as_str()), (1, 3, NEW));
    let alert = alerts.try_recv().unwrap();
    assert_eq!((alert.kind.as_str(), alert.id, alert.exe_path.as_deref()), ("ask", 0, Some(NEW)));
    assert!(alerts.try_recv().is_err());

    // Allowed until the next start of Windows, which a restart of the service is not.
    let status = p.answer(&NEW.to_uppercase(), true, AnswerDuration::Restart).unwrap();
    assert!(status.waiting.is_empty() && !pc.blocks(NEW, "9.9.9.9", 1));
    drop(p);
    pc.pc().boot += 2;
    let p = pc.protection(&dir.0);
    p.tick(true);
    assert!(!pc.blocks(NEW, "9.9.9.9", 1) && !pc.blocks(KNOWN, "9.9.9.9", 1));
    drop(p);
    pc.pc().boot += HOUR;
    let p = pc.protection(&dir.0);
    p.tick(true);
    assert!(pc.blocks(NEW, "9.9.9.9", 1) && !pc.blocks(KNOWN, "9.9.9.9", 1));

    // Blocked for good: no more questions, also after off and on.
    pc.tries(&p, NEW_DEVICE, "9.9.9.9");
    p.answer(NEW, false, AnswerDuration::Always).unwrap();
    p.set_ask(Mode::Off).unwrap();
    p.set_ask(Mode::Ask).unwrap();
    pc.tries(&p, NEW_DEVICE, "9.9.9.9");
    assert!(p.ask().waiting.is_empty() && pc.blocks(NEW, "9.9.9.9", 1));
    p.forget(NEW).unwrap();
    pc.tries(&p, NEW_DEVICE, "9.9.9.9");
    assert_eq!(p.ask().waiting.len(), 1);

    // An allowed program that Windows blocks anyway gets a second filter, and loses it when blocked.
    pc.tries(&p, r"\Device\harddiskvolume1\test.exe".to_lowercase().as_str(), "9.9.9.9");
    assert!(!pc.blocks(r"\device\harddiskvolume1\test.exe", "9.9.9.9", 1) && p.ask().waiting.len() == 1);
    p.answer(KNOWN, false, AnswerDuration::Always).unwrap();
    assert!(pc.blocks(r"\device\harddiskvolume1\test.exe", "9.9.9.9", 1) && pc.blocks(KNOWN, "9.9.9.9", 1));

    for i in 0..150 {
        pc.tries(&p, &format!(r"\device\harddiskvolume1\{i}.exe"), "9.9.9.9");
    }
    assert_eq!(p.ask().waiting.len(), ask::MAX_WAITING);
}

#[test]
fn an_updated_program_keeps_its_answer_only_if_it_is_the_same_one() {
    let version = |n: u32| (format!(r"C:\u\app-1.0.{n}\chat.exe"), format!(r"\device\harddiskvolume1\u\app-1.0.{n}\chat.exe"));
    let (pc, dir) = (FakePc::default(), Dir::new());
    let p = pc.protection(&dir.0);
    let answer = |n| p.ask().answers.into_iter().find(|a| a.path == version(n).0).map(|a| a.allow);
    let tries = |n| pc.tries(&p, &version(n).1, "9.9.9.9");
    pc.pc().publisher = Some("Chat Inc.");
    p.set_ask(Mode::Ask).unwrap();
    p.tick(false);
    assert!(dir.read("ask.json").contains("Chat Inc."));

    // The same path of somebody else, or of nobody, in a folder where everybody can write.
    for (n, publisher) in [(2, None), (3, Some("Other Ltd"))] {
        pc.pc().publisher = publisher;
        tries(n);
        assert_eq!(answer(n), None);
        assert!(pc.blocks(&version(n).0, "9.9.9.9", 1));
    }
    assert_eq!(p.ask().waiting.len(), 2);
    // The real update. The old file is gone, and so is its answer.
    (pc.pc().publisher, pc.pc().gone) = (Some("Chat Inc."), vec![V1.into()]);
    tries(4);
    assert_eq!((answer(4), answer(1), p.ask().waiting.len()), (Some(true), None, 2));
    assert!(!pc.blocks(&version(4).0, "9.9.9.9", 1) && pc.blocks(V1, "9.9.9.9", 1));
    // Not signed, but only administrators can write there.
    (pc.pc().publisher, pc.pc().protected) = (None, true);
    tries(5);
    assert_eq!(answer(5), Some(true));
    // A block needs no proof.
    p.answer(&version(5).0, false, AnswerDuration::Always).unwrap();
    pc.pc().protected = false;
    tries(6);
    assert_eq!((answer(6), p.ask().waiting.len()), (Some(false), 2));
    assert!(pc.blocks(&version(6).0, "9.9.9.9", 1));
}

#[test]
fn nothing_is_asked_where_windows_does_not_report() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    pc.pc().reports = false;
    let p = pc.protection(&dir.0);
    assert_eq!(p.set_ask(Mode::Ask).unwrap_err(), EVENTS_OFF);
    assert!(!pc.pc().is_open && p.ask().available && p.ask().mode == Mode::Off);
    // Turned off later by somebody else: a program that nobody is asked about must not stay blocked.
    pc.pc().reports = true;
    p.set_ask(Mode::Ask).unwrap();
    assert!(pc.blocks(NEW, "9.9.9.9", 1));
    pc.pc().reports = false;
    p.tick(true);
    assert!(!pc.blocks(NEW, "9.9.9.9", 1));
    let status = p.ask();
    assert_eq!((status.available, status.error.as_deref()), (false, Some(EVENTS_OFF)));
    pc.pc().reports = true;
    p.tick(true);
    assert!(pc.blocks(NEW, "9.9.9.9", 1) && p.ask().error.is_none());
}

#[test]
fn the_guard_follows_the_vpn_and_a_restarted_platform() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let p = pc.protection(&dir.0);
    p.set_guard(true, Some("{2}"), vec![KNOWN.into()], true).unwrap();
    assert!(!pc.blocks(NEW, "9.9.9.9", 2) && pc.blocks(NEW, "9.9.9.9", 1));
    let vpn = pc.pc().adapters.pop().unwrap();
    assert!(pc.blocks(NEW, "9.9.9.9", 1), "blocked before anybody notices");
    p.tick(false);
    let status = p.guard();
    assert!(status.blocking && !status.adapter_up && status.settings.adapter_name.as_deref() == Some("wg0"));
    assert!(pc.blocks(NEW, "9.9.9.9", 2) && !pc.blocks(KNOWN, "9.9.9.9", 1));
    // It comes back as a new adapter.
    pc.pc().adapters.push(NetAdapter { luid: 9, id: "{9}".into(), ..vpn });
    p.tick(false);
    assert!(!pc.blocks(NEW, "9.9.9.9", 9) && pc.blocks(NEW, "9.9.9.9", 2));
    let status = p.guard();
    assert!(!status.blocking && status.adapter_up && status.settings.adapter.as_deref() == Some("{9}"));

    pc.pc().is_gone = true;
    pc.pc().filters.clear();
    p.tick(true);
    assert!(pc.pc().opened == 2 && pc.blocks(NEW, "9.9.9.9", 1) && p.guard().error.is_none());
}

#[test]
fn damaged_files_are_off_and_stay_until_something_is_saved() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let files = [
        ("countries.json", r#"{"enabled":true,"codes":["C"]}"#),
        ("ask.json", r#"{"mode":"ask","#),
        ("vpn-guard.json", r#"{"enabled":true}"#),
    ];
    for (file, text) in files {
        std::fs::write(dir.0.join(file), text).unwrap();
    }
    turn_saved_off(&dir.0).unwrap();
    let p = pc.protection(&dir.0);
    p.tick(true);
    p.turn_all_off().unwrap();
    for error in [p.countries().error, p.ask().error, p.guard().error] {
        assert!(error.unwrap().contains("damaged"));
    }
    for (file, text) in files {
        assert_eq!(dir.read(file), text);
    }
    assert_eq!(pc.pc().opened, 0);
    assert_eq!(p.set_ask(Mode::Ask).unwrap().error, None);
    p.turn_all_off().unwrap();
    assert!(!pc.pc().is_open && p.ask().mode == Mode::Off && p.ask().answers.len() == 2);
}

#[test]
fn the_thread_sleeps_until_something_is_on_and_ends() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let p = Arc::new(pc.protection(&dir.0));
    let thread = std::thread::spawn({
        let p = Arc::clone(&p);
        move || p.run()
    });
    p.set_guard(true, Some("wg0"), vec![], true).unwrap();
    pc.pc().adapters.pop();
    let start = Instant::now();
    while pc.blocks(NEW, "9.9.9.9", 1) && !pc.blocks(NEW, "9.9.9.9", 2) {
        assert!(start.elapsed() < TICK * 5, "not noticed");
        std::thread::sleep(Duration::from_millis(10));
    }
    p.turn_all_off().unwrap();
    p.stop();
    thread.join().unwrap();
}
