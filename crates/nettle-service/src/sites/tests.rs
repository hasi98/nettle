// SPDX-License-Identifier: GPL-3.0-or-later
// All tests use this made-up PC. None of them opens WinDivert or the network.
use super::*;

const NOW: i64 = 1_766_600_000;
const DAY: i64 = 86_400;
const HOUR: i64 = 3600;

#[derive(Default)]
struct Fake {
    running: usize,
    starts: usize,
    policy: Option<Arc<Policy>>,
    seen: Option<Seen>,
    refuses: bool,
    failure: Option<String>,
    flushed: usize,
    encrypted: bool,
    now: i64,
    /// What the server has: the version, and the text. None if it does not answer.
    server: Option<(&'static str, String)>,
    /// The ETag of each request.
    asked: Vec<Option<String>>,
}

#[derive(Clone)]
pub struct FakePc(Arc<Mutex<Fake>>);

impl Default for FakePc {
    fn default() -> Self {
        Self(Arc::new(Mutex::new(Fake { now: NOW, ..Default::default() })))
    }
}

impl FakePc {
    pub fn sites(&self, dir: &Path) -> Sites {
        Sites::new(dir, Arc::new(self.clone()))
    }
    fn pc(&self) -> MutexGuard<'_, Fake> {
        hold(&self.0)
    }
    // Copies, as two locks in one statement would wait for each other.
    fn running(&self) -> usize {
        self.pc().running
    }
    fn starts(&self) -> usize {
        self.pc().starts
    }
    fn flushed(&self) -> usize {
        self.pc().flushed
    }
    fn asked(&self) -> Vec<Option<String>> {
        self.pc().asked.clone()
    }
    fn blocks(&self, name: &str) -> Option<Reason> {
        let pc = self.pc();
        let policy = pc.policy.as_ref().filter(|_| pc.running == 1);
        policy.and_then(|p| p.reason(name)).map(|(reason, _)| reason)
    }
}

struct FakeEngine(FakePc);
impl Engine for FakeEngine {
    fn set_policy(&self, policy: Arc<Policy>) {
        self.0.pc().policy = Some(policy);
    }
    fn failure(&self) -> Option<String> {
        self.0.pc().failure.clone()
    }
}
impl Drop for FakeEngine {
    fn drop(&mut self) {
        self.0.pc().running -= 1;
    }
}

impl System for FakePc {
    fn check(&self) -> Result<(), String> {
        Ok(())
    }
    fn start(&self, policy: Arc<Policy>, seen: Seen) -> Result<Box<dyn Engine>, String> {
        let mut pc = self.pc();
        if pc.refuses {
            return Err("refused".into());
        }
        assert_eq!(pc.running, 0, "two handles");
        pc.running = 1;
        pc.starts += 1;
        pc.failure = None;
        (pc.policy, pc.seen) = (Some(policy), Some(seen));
        Ok(Box::new(FakeEngine(self.clone())))
    }
    fn fetch(
        &self,
        url: &str,
        etag: Option<&str>,
        on_data: &mut dyn FnMut(&[u8]) -> Result<(), String>,
    ) -> Result<Fetched, String> {
        assert!(url.starts_with("https://"));
        self.pc().asked.push(etag.map(String::from));
        let Some((version, text)) = self.pc().server.clone() else {
            return Err("no answer".into());
        };
        if etag == Some(version) {
            return Ok(Fetched::NotModified);
        }
        for part in text.as_bytes().chunks(7) {
            on_data(part)?;
        }
        Ok(Fetched::Done { etag: Some(version.into()) })
    }
    fn flush_dns(&self) {
        self.pc().flushed += 1;
    }
    fn has_encrypted_dns(&self) -> bool {
        self.pc().encrypted
    }
    fn own_programs(&self) -> Vec<String> {
        vec![r"C:\Nettle\nettle-ui.exe".into()]
    }
    fn svchost(&self) -> String {
        r"C:\Windows\System32\svchost.exe".into()
    }
    fn now(&self) -> i64 {
        self.pc().now
    }
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

/// For the tests of the engine.
pub fn policy(blocked: &[&str], encrypted: bool) -> Arc<Policy> {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    let mut settings = settings(blocked, &[], &[]);
    settings.block_encrypted_dns = encrypted;
    sites.set(settings).unwrap();
    let policy = hold(&sites.state).policy.clone();
    policy.unwrap()
}

fn settings(blocked: &[&str], allowed: &[&str], lists: &[&str]) -> SitesSettings {
    SitesSettings {
        enabled: true,
        blocked: names(blocked),
        allowed: names(allowed),
        lists: names(lists),
        block_encrypted_dns: false,
    }
}

struct Dir(PathBuf);
impl Dir {
    fn new() -> Self {
        let name = format!("nettle-sites-{}-{}", std::process::id(), rand::random::<u32>());
        let dir = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn list(sites: &Sites, id: &str) -> ListView {
    sites.status().lists.into_iter().find(|l| l.id == id).unwrap()
}

/// `count` names, of which `ads.example.com` is one.
fn text(count: usize) -> String {
    (1..count).map(|i| format!("ad{i}.example.com\n")).collect::<String>() + "ads.example.com\nnot a name\n"
}

#[test]
fn the_driver_is_open_only_while_there_is_something_to_block() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    sites.set(settings(&[], &["a.com"], &["ads"])).unwrap();
    assert_eq!(pc.starts(), 0);
    let status = sites.set(settings(&["https://www.Bad.com/x", "bad.com"], &["good.bad.com"], &[])).unwrap();
    assert_eq!(status.blocked, ["bad.com"]);
    assert_eq!((pc.blocks("www.bad.com"), pc.blocks("x.good.bad.com")), (Some(Reason::User), None));
    sites.set(settings(&["worse.com"], &[], &[])).unwrap();
    assert_eq!((pc.blocks("bad.com"), pc.blocks("worse.com")), (None, Some(Reason::User)));
    assert_eq!((pc.starts(), pc.flushed()), (1, 3));

    // As after a restart of the service.
    drop(sites);
    assert_eq!(pc.running(), 0);
    let sites = pc.sites(&dir.0);
    assert_eq!(pc.blocks("worse.com"), Some(Reason::User));
    let off = SitesSettings { enabled: false, ..settings(&["worse.com"], &[], &[]) };
    assert!(!sites.set(off).unwrap().enabled);
    assert_eq!(pc.running(), 0);

    sites.set(settings(&["worse.com"], &[], &[])).unwrap();
    sites.stop();
    assert_eq!(pc.running(), 0);
    assert!(sites.set(settings(&[], &[], &[])).is_err());
    assert_eq!(sites.set_scheduled(names(&["a.com"])), None);
    assert_eq!(pc.running(), 0);
}

#[test]
fn a_change_that_fails_leaves_everything_as_it_was() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    pc.pc().refuses = true;
    assert_eq!(sites.set(settings(&["bad.com"], &[], &[])).unwrap_err(), "refused");
    let status = sites.status();
    assert!(!status.enabled && status.blocked.is_empty() && status.error.is_none());
    pc.pc().refuses = false;

    let many: Vec<String> = (0..501).map(|i| format!("s{i}.com")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(sites.set(settings(&many, &[], &[])).unwrap_err().contains("500"));
    sites.set(settings(&many[1..], &many[1..], &[])).unwrap();

    // The driver stops: traffic passes, the page says so, and it is tried again later.
    pc.pc().failure = Some("The driver stopped".into());
    sites.tick();
    assert_eq!((pc.running(), sites.status().error.as_deref()), (0, Some("The driver stopped")));
    sites.tick();
    assert_eq!(pc.running(), 0);
    if let (Some((_, since)), Some(past)) = (&mut hold(&sites.state).error, Instant::now().checked_sub(RETRY)) {
        *since = past;
    }
    sites.tick();
    assert_eq!((pc.running(), sites.status().error), (1, None));
}

#[test]
fn a_damaged_file_is_kept_until_something_new_is_saved() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let file = dir.0.join("sites.json");
    for damaged in ["{\"enabled\":true", r#"{"enabled":true,"blocked":["co.uk"]}"#] {
        std::fs::write(&file, damaged).unwrap();
        let sites = pc.sites(&dir.0);
        let status = sites.status();
        assert!(!status.enabled && status.error.unwrap().contains("damaged"));
        turn_saved_off(&dir.0).unwrap();
        sites.turn_off().unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), damaged);
        assert!(sites.set(settings(&["bad.com"], &[], &[])).unwrap().error.is_none());
    }
    turn_saved_off(&dir.0).unwrap();
    let status = pc.sites(&dir.0).status();
    assert!(!status.enabled && status.blocked == ["bad.com"]);
}

#[test]
fn schedules_work_on_their_own_and_win_over_equal_allowed_sites() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    let schedule = names(&["video.com", "bad.com"]);
    assert_eq!(sites.set_scheduled(schedule.clone()), None);
    assert_eq!(pc.blocks("video.com"), Some(Reason::Schedule));
    sites.set(settings(&["bad.com"], &["video.com", "learn.video.com"], &[])).unwrap();
    let flushed = pc.flushed();
    sites.set_scheduled(schedule);
    assert_eq!(pc.flushed(), flushed, "nothing changed");
    assert_eq!(
        ["m.video.com", "learn.video.com", "bad.com"].map(|name| pc.blocks(name)),
        [Some(Reason::Schedule), None, Some(Reason::User)]
    );
    // Clearing all rules ends the rest, and the automatic rules end their part.
    sites.turn_off().unwrap();
    assert_eq!(pc.blocks("video.com"), Some(Reason::Schedule));
    sites.set_scheduled(vec![]);
    assert_eq!(pc.running(), 0);
    pc.pc().refuses = true;
    assert_eq!(sites.set_scheduled(names(&["video.com"])).as_deref(), Some("refused"));
}

#[test]
fn a_list_is_downloaded_once_a_day_and_kept() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    pc.pc().server = Some(("v1", text(100)));
    // Nothing is downloaded while no list is on, or the switch is off.
    let off = SitesSettings { enabled: false, ..settings(&[], &[], &["ads"]) };
    for no_list in [settings(&["bad.com"], &[], &[]), off] {
        sites.set(no_list).unwrap();
        sites.update_lists();
    }
    assert!(pc.asked().is_empty());

    sites.set(settings(&[], &["ad7.example.com"], &["ads"])).unwrap();
    assert_eq!((list(&sites, "ads").state, pc.running()), ("loading", 0));
    sites.update_lists();
    let ads = list(&sites, "ads");
    assert_eq!((ads.state, ads.domains, ads.skipped, ads.updated), ("ready", 100, 1, Some(NOW)));
    assert_eq!(
        ["x.ads.example.com", "ad7.example.com", "example.com"].map(|name| pc.blocks(name)),
        [Some(Reason::List), None, None]
    );
    sites.update_lists();
    pc.pc().now += DAY;
    sites.update_lists();
    assert_eq!(pc.asked(), [None, Some("v1".to_string())]);
    assert_eq!(list(&sites, "ads").updated, Some(NOW + DAY));

    // After a restart the copy is used, without a download.
    drop(sites);
    let sites = pc.sites(&dir.0);
    sites.update_lists();
    assert_eq!((pc.asked().len(), pc.blocks("ads.example.com")), (2, Some(Reason::List)));

    // A copy that somebody changed is used, but fetched again as a whole.
    drop(sites);
    std::fs::write(dir.0.join("lists/ads.txt"), "other.example.com").unwrap();
    let sites = pc.sites(&dir.0);
    sites.update_lists();
    assert_eq!(pc.asked()[2..], [None]);
    assert_eq!(list(&sites, "ads").domains, 100);
    assert!(!dir.0.join("lists/ads.new").exists());
}

#[test]
fn a_bad_new_version_does_not_replace_the_old_one() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    sites.set(settings(&[], &[], &["ads"])).unwrap();
    sites.update_lists();
    let ads = list(&sites, "ads");
    assert_eq!(ads.state, "failed");
    assert_eq!(ads.error.as_deref(), Some("no answer"));
    // An hour later, then two hours, and in the end once a day.
    let tries = |after: i64| {
        pc.pc().now += after;
        sites.update_lists();
        pc.asked().len()
    };
    assert_eq!([tries(HOUR - 1), tries(1), tries(HOUR), tries(HOUR)], [1, 2, 2, 3]);
    for _ in 0..5 {
        tries(DAY);
    }
    assert_eq!([tries(DAY - 1), tries(1)], [8, 9]);

    pc.pc().server = Some(("v1", text(100)));
    tries(DAY);
    assert_eq!((list(&sites, "ads").state, list(&sites, "ads").error), ("ready", None));
    for bad in ["<html>\nnothing here\n</html>".to_string(), text(49)] {
        pc.pc().server = Some(("v2", bad));
        tries(DAY);
        let ads = list(&sites, "ads");
        assert_eq!((ads.state, ads.domains), ("ready", 100));
        assert!(ads.error.is_some());
    }
    pc.pc().server = Some(("v3", text(50)));
    tries(DAY);
    assert_eq!((list(&sites, "ads").domains, list(&sites, "ads").error), (50, None));
    let copy = std::fs::read_to_string(dir.0.join("lists/ads.txt")).unwrap();
    assert_eq!(copy, text(50));
}

#[test]
fn encrypted_dns_of_windows_is_left_alone() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    let wanted = SitesSettings { block_encrypted_dns: true, ..settings(&["bad.com"], &[], &[]) };
    assert!(sites.set(wanted).unwrap().note.is_none());
    assert_eq!(pc.blocks("dns.google"), Some(Reason::EncryptedDns));
    pc.pc().encrypted = true;
    sites.tick();
    assert_eq!((pc.blocks("dns.google"), pc.blocks("bad.com")), (None, Some(Reason::User)));
    assert!(sites.status().note.is_some());
}

#[test]
fn what_was_blocked_is_counted_in_memory_only() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = pc.sites(&dir.0);
    sites.set(settings(&["bad.com"], &[], &[])).unwrap();
    let seen = pc.pc().seen.clone().unwrap();
    let block = |name: &str| seen(name, Reason::User, Some("bad.com"));
    // Two kinds of addresses at once are one try.
    block("www.bad.com");
    block("www.bad.com");
    block("a.bad.com");
    seen(nettle_sites::dns::FIREFOX_CANARY, Reason::EncryptedDns, None);
    pc.pc().now += 1;
    block("www.bad.com");
    let status = sites.status();
    assert_eq!(status.blocked_today, 3);
    let rows: Vec<_> = status.recent.iter().map(|r| (r.name.as_str(), r.count, r.last)).collect();
    assert_eq!(rows, [("www.bad.com", 2, NOW + 1), ("a.bad.com", 1, NOW)]);
    (0..500).for_each(|i| block(&format!("{i}.bad.com")));
    assert_eq!(sites.status().recent.len(), MAX_RECENT);
    pc.pc().now += 2 * DAY;
    assert_eq!(sites.status().blocked_today, 0);
    for file in std::fs::read_dir(&dir.0).unwrap() {
        let text = std::fs::read_to_string(file.unwrap().path()).unwrap();
        assert!(!text.contains("a.bad.com"), "{text}");
    }
}

#[test]
fn the_threads_end() {
    let (pc, dir) = (FakePc::default(), Dir::new());
    let sites = Arc::new(pc.sites(&dir.0));
    pc.pc().server = Some(("v1", text(10)));
    let threads = [Sites::run, Sites::run_lists].map(|run| {
        let sites = Arc::clone(&sites);
        std::thread::spawn(move || run(&sites))
    });
    // Without waiting for the next round.
    sites.set(settings(&[], &[], &["malware"])).unwrap();
    let start = Instant::now();
    while pc.blocks("ads.example.com").is_none() {
        assert!(start.elapsed() < Duration::from_secs(20));
        std::thread::sleep(Duration::from_millis(5));
    }
    sites.stop();
    for thread in threads {
        thread.join().unwrap();
    }
}
