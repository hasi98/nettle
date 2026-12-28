// SPDX-License-Identifier: GPL-3.0-or-later
// All tests use this made-up computer. None of them uses the network.

use super::*;

const NOW: i64 = 1_766_600_000;
const DAY: i64 = 86_400;
const HOUR: i64 = 3600;

#[derive(Default)]
struct Pc {
    flushed: usize,
    now: i64,
    /// What the server has: the version, and the text. None if it does not answer.
    server: Option<(&'static str, String)>,
    /// The ETag of each request.
    asked: Vec<Option<String>>,
}

#[derive(Clone)]
struct Fake(Arc<Mutex<Pc>>);

impl Fake {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Pc { now: NOW, ..Default::default() })))
    }

    fn sites(&self, folder: &Folder) -> Sites {
        Sites::load(&folder.0, Arc::new(self.clone()), Vec::new)
    }

    fn pc(&self) -> MutexGuard<'_, Pc> {
        hold(&self.0)
    }
}

impl System for Fake {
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

    fn asks_resolved(&self) -> bool {
        false
    }

    fn now(&self) -> i64 {
        self.pc().now
    }
}

struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        let name = format!("nettle-sites-{}-{}", std::process::id(), rand::random::<u32>());
        let folder = std::env::temp_dir().join(name);
        std::fs::create_dir_all(&folder).unwrap();
        Self(folder)
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// For the tests of other parts.
pub fn sites_in(folder: &Path) -> Arc<Sites> {
    Arc::new(Sites::load(folder, Arc::new(Fake::new()), Vec::new))
}

fn names(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

fn settings(blocked: &[&str], allowed: &[&str], lists: &[&str]) -> Settings {
    Settings {
        enabled: true,
        blocked: names(blocked),
        allowed: names(allowed),
        lists: names(lists),
        block_encrypted_dns: false,
    }
}

/// For the tests of the forwarder.
pub fn policy(blocked: &[&str]) -> Arc<Policy> {
    let folder = Folder::new();
    let sites = Fake::new().sites(&folder);
    sites.set(settings(blocked, &[], &[])).unwrap();
    let policy = hold(&sites.state).policy.clone();
    policy.unwrap()
}

fn is_on(sites: &Sites) -> bool {
    hold(&sites.state).policy.is_some()
}

fn blocks(sites: &Sites, name: &str) -> Option<Reason> {
    let policy = hold(&sites.state).policy.clone();
    policy.and_then(|p| p.reason(name).map(|(reason, _)| reason))
}

fn list(sites: &Sites, id: &str) -> Value {
    let status = sites.status();
    status["lists"].as_array().unwrap().iter().find(|l| l["id"] == id).unwrap().clone()
}

/// `count` names, of which `ads.example.com` is one.
fn text(count: usize) -> String {
    (1..count).map(|i| format!("ad{i}.example.com\n")).collect::<String>() + "ads.example.com\nnot a name\n"
}

#[test]
fn the_forwarder_is_on_only_while_there_is_something_to_block() {
    let (fake, folder) = (Fake::new(), Folder::new());
    let sites = fake.sites(&folder);
    sites.set(settings(&[], &["a.com"], &["ads"])).unwrap();
    assert!(!is_on(&sites));
    sites.set(settings(&["https://www.Bad.com/x", "bad.com"], &["good.bad.com"], &[])).unwrap();
    assert_eq!(sites.status()["blocked"], json!(["bad.com"]));
    assert_eq!((blocks(&sites, "www.bad.com"), blocks(&sites, "x.good.bad.com")), (Some(Reason::User), None));
    assert_eq!(fake.pc().flushed, 2);

    // As after a restart of the service.
    let sites = fake.sites(&folder);
    assert_eq!(blocks(&sites, "bad.com"), Some(Reason::User));
    assert_eq!((sites.panic(), is_on(&sites)), (Ok(true), false));
    let status = fake.sites(&folder).status();
    assert_eq!((&status["enabled"], &status["blocked"]), (&json!(false), &json!(["bad.com"])));
    assert_eq!(sites.panic(), Ok(false));

    let many: Vec<String> = (0..501).map(|i| format!("s{i}.com")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    assert!(sites.set(settings(&many, &[], &[])).unwrap_err().contains("500"));
    assert!(sites.set(settings(&["bad.com", "co.uk"], &[], &[])).unwrap_err().starts_with("co.uk: "));
    assert!(sites.set(settings(&[], &[], &["nothing"])).is_err());
    assert!(!is_on(&sites));
    sites.set(settings(&many[1..], &many[1..], &[])).unwrap();
}

#[test]
fn a_kernel_without_the_forwarder_refuses_to_turn_it_on() {
    let (fake, folder) = (Fake::new(), Folder::new());
    let sites = fake.sites(&folder);
    sites.forwarder.connect(Err("too old".into()));
    assert_eq!(sites.set(settings(&["bad.com"], &[], &[])), Err("too old".into()));
    assert_eq!(sites.set_scheduled(names(&["bad.com"])).as_deref(), Some("too old"));
    let status = sites.status();
    assert_eq!((&status["available"], &status["enabled"], &status["error"]), (&json!(false), &json!(false), &json!("too old")));
    sites.set(Settings::default()).unwrap();
}

#[test]
fn a_damaged_file_is_kept_until_something_new_is_saved() {
    let (fake, folder) = (Fake::new(), Folder::new());
    let file = folder.0.join("sites.json");
    let co_uk = r#"{"enabled":true,"blocked":["co.uk"],"allowed":[],"lists":[],"block_encrypted_dns":false}"#;
    for damaged in ["{\"enabled\":true", co_uk] {
        std::fs::write(&file, damaged).unwrap();
        let sites = fake.sites(&folder);
        let status = sites.status();
        assert!(status["enabled"] == false && status["error"].as_str().unwrap().contains("cannot be read"));
        sites.panic().unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), damaged);
        sites.set(settings(&["bad.com"], &[], &[])).unwrap();
        assert_eq!(sites.status()["error"], Value::Null);
    }
}

#[test]
fn schedules_work_on_their_own_and_win_over_equal_allowed_sites() {
    let (fake, folder) = (Fake::new(), Folder::new());
    let sites = fake.sites(&folder);
    let schedule = names(&["video.com", "bad.com"]);
    assert_eq!(sites.set_scheduled(schedule.clone()), None);
    assert_eq!(blocks(&sites, "video.com"), Some(Reason::Schedule));
    sites.set(settings(&["bad.com"], &["video.com", "learn.video.com"], &[])).unwrap();
    let flushed = fake.pc().flushed;
    sites.set_scheduled(schedule);
    assert_eq!(fake.pc().flushed, flushed, "nothing changed");
    assert_eq!(
        ["m.video.com", "learn.video.com", "bad.com"].map(|name| blocks(&sites, name)),
        [Some(Reason::Schedule), None, Some(Reason::User)]
    );
    sites.panic().unwrap();
    assert!(!is_on(&sites));
}

#[test]
fn check_says_what_happens_and_why() {
    let (fake, folder) = (Fake::new(), Folder::new());
    let sites = fake.sites(&folder);
    sites.set(settings(&["bad.com"], &["good.bad.com"], &[])).unwrap();
    for (name, answer) in [
        ("https://www.bad.com/", json!({"name": "bad.com", "blocked": true, "reason": "user", "entry": "bad.com"})),
        ("x.good.bad.com", json!({"name": "x.good.bad.com", "blocked": false, "reason": "user", "entry": "good.bad.com"})),
        ("other.com", json!({"name": "other.com", "blocked": false, "reason": null, "entry": null})),
    ] {
        assert_eq!(sites.check(name).unwrap(), answer);
    }
    assert!(sites.check("not a name").is_err());
}

#[test]
fn a_list_is_downloaded_once_a_day_and_kept() {
    let (fake, folder) = (Fake::new(), Folder::new());
    let sites = fake.sites(&folder);
    fake.pc().server = Some(("v1", text(100)));
    // Nothing is downloaded while no list is on, or the switch is off.
    let off = Settings { enabled: false, ..settings(&[], &[], &["ads"]) };
    for no_list in [settings(&["bad.com"], &[], &[]), off] {
        sites.set(no_list).unwrap();
        sites.update_lists();
    }
    assert!(fake.pc().asked.is_empty());

    sites.set(settings(&[], &["ad7.example.com"], &["ads"])).unwrap();
    assert_eq!((&list(&sites, "ads")["state"], is_on(&sites)), (&json!("loading"), false));
    sites.update_lists();
    let ads = list(&sites, "ads");
    assert_eq!(
        (&ads["state"], &ads["domains"], &ads["skipped"], &ads["updated"]),
        (&json!("ready"), &json!(100), &json!(1), &json!(NOW))
    );
    assert_eq!(
        ["x.ads.example.com", "ad7.example.com", "example.com"].map(|name| blocks(&sites, name)),
        [Some(Reason::List), None, None]
    );
    sites.update_lists();
    fake.pc().now += DAY;
    sites.update_lists();
    assert_eq!(fake.pc().asked, [None, Some("v1".to_string())]);
    assert_eq!(list(&sites, "ads")["updated"], NOW + DAY);

    // After a restart the copy is used, without a download.
    drop(sites);
    let sites = fake.sites(&folder);
    sites.update_lists();
    assert_eq!((fake.pc().asked.len(), blocks(&sites, "ads.example.com")), (2, Some(Reason::List)));

    // A copy that somebody changed is used, but fetched again as a whole.
    drop(sites);
    std::fs::write(folder.0.join("lists/ads.txt"), "other.example.com").unwrap();
    let sites = fake.sites(&folder);
    sites.update_lists();
    assert_eq!(fake.pc().asked[2..], [None]);
    assert_eq!(list(&sites, "ads")["domains"], 100);
    assert!(!folder.0.join("lists/ads.new").exists());
}

#[test]
fn a_bad_new_version_does_not_replace_the_old_one() {
    let (fake, folder) = (Fake::new(), Folder::new());
    let sites = fake.sites(&folder);
    sites.set(settings(&[], &[], &["ads"])).unwrap();
    sites.update_lists();
    let ads = list(&sites, "ads");
    assert_eq!(ads["state"], "failed");
    assert!(ads["error"].as_str().unwrap().contains("no answer"));
    // An hour later, then two hours, and in the end once a day.
    let tries = |after: i64| {
        fake.pc().now += after;
        sites.update_lists();
        fake.pc().asked.len()
    };
    assert_eq!([tries(HOUR - 1), tries(1), tries(HOUR), tries(HOUR)], [1, 2, 2, 3]);
    (0..5).for_each(|_| _ = tries(DAY));
    assert_eq!([tries(DAY - 1), tries(1)], [8, 9]);

    fake.pc().server = Some(("v1", text(100)));
    tries(DAY);
    let ads = list(&sites, "ads");
    assert_eq!((&ads["state"], &ads["error"]), (&json!("ready"), &Value::Null));
    for bad in ["<html>\nnothing here\n</html>".to_string(), text(49)] {
        fake.pc().server = Some(("v2", bad));
        tries(DAY);
        let ads = list(&sites, "ads");
        assert_eq!((&ads["state"], &ads["domains"]), (&json!("ready"), &json!(100)));
        assert!(ads["error"].is_string());
    }
    fake.pc().server = Some(("v3", text(50)));
    tries(DAY);
    let ads = list(&sites, "ads");
    assert_eq!((&ads["domains"], &ads["error"]), (&json!(50), &Value::Null));
    let copy = std::fs::read_to_string(folder.0.join("lists/ads.txt")).unwrap();
    assert_eq!(copy, text(50));
}

#[test]
fn what_was_blocked_is_counted_in_memory_only() {
    let mut recent = Recent::default();
    let mut block = |name: &str, now: i64| recent.add(name, Reason::User, Some("bad.com"), now);
    // Two kinds of addresses at once are one try.
    block("www.bad.com", NOW);
    block("www.bad.com", NOW);
    block("a.bad.com", NOW);
    block(nettle_sites::dns::FIREFOX_CANARY, NOW);
    block("www.bad.com", NOW + 1);
    assert_eq!(recent.today, 3);
    let rows: Vec<_> = recent.rows.iter().map(|r| (r.name.as_str(), r.count, r.last)).collect();
    assert_eq!(rows, [("www.bad.com", 2, NOW + 1), ("a.bad.com", 1, NOW)]);
    (0..500).for_each(|i| recent.add(&format!("{i}.bad.com"), Reason::User, None, NOW));
    assert_eq!(recent.rows.len(), MAX_RECENT);
    recent.start_day(NOW + 2 * DAY);
    assert_eq!(recent.today, 0);
}

#[test]
fn finds_programs_that_ask_systemd_resolved() {
    for (text, asks) in [
        ("passwd: files\nhosts: files myhostname resolve [!UNAVAIL=return] dns\n", true),
        ("hosts:files mdns4_minimal [NOTFOUND=return] dns # resolve\n#hosts: resolve\npasswd: resolve", false),
        ("", false),
    ] {
        assert_eq!(names_resolved(text), asks, "{text}");
    }
}
