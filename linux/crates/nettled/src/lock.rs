// SPDX-License-Identifier: GPL-3.0-or-later

//! The lock: while it is on, members of the group `nettle` can look at everything but change nothing.
//!
//! Three things open it: a command signed by the PC that manages this one, the passcode, or an
//! administrator, who is whoever connects to the socket as root.
//!
//! What must not be forgotten is in a file that only root can read. That the lock is open, and the
//! permission to choose a passcode, are kept in memory only, so a restart closes it. Those times and
//! the wait after wrong tries run on a clock that nobody can set.

use std::collections::VecDeque;
use std::sync::{Mutex, MutexGuard};

use nettle_lock::{from_hex, open, random, to_hex, verify_command, Challenge, Sealed, LOCKED, MAX_PASSCODE, MIN_PASSCODE};
use ring::agreement::EphemeralPrivateKey;
use ring::pbkdf2;
use serde::{Deserialize, Serialize};

/// How long Nettle stays open after a passcode or an administrator opened it.
pub const OPEN_SECS: i64 = 600;
/// How long an administrator's permission to choose a passcode lasts.
const GRANT_SECS: i64 = 120;
const CHALLENGE_SECS: i64 = 60;
const MAX_CHALLENGES: usize = 32;
const FREE_TRIES: u32 = 5;
const MAX_WAIT_SECS: i64 = 3600;
const ROUNDS: u32 = if cfg!(test) { 1000 } else { 600_000 };

const NOT_ON: &str = "The lock is not on.";
const NO_RANDOM: &str = "The system gave no random numbers.";
const NO_OWNER: &str = "No other PC manages this one.";
const LATE: &str = "This took too long. Try again.";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    /// The public key of the PC that manages this one, as hex.
    pub id: String,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Passcode {
    salt: String,
    hash: String,
    rounds: u32,
}

/// A lock that is on, as it is saved. No file means that it is off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Saved {
    owner: Option<Owner>,
    passcode: Option<Passcode>,
    #[serde(default)]
    wrong: u32,
    #[serde(default)]
    wait_until: i64,
    /// The secret key of this service, for the PC that manages this one to recognize it.
    seed: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Now {
    /// Unix seconds. Can be set by hand.
    pub utc: i64,
    /// Seconds since the computer started, also while it slept.
    pub up: i64,
}

/// What the lock needs from the computer.
pub trait Host: Send + Sync {
    fn load(&self) -> Result<Option<Saved>, String>;
    /// `None` removes the lock. Returns when it is safely on the disk.
    fn save(&self, saved: Option<&Saved>) -> Result<(), String>;
    fn now(&self) -> Now;
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    pub available: bool,
    pub locked: bool,
    /// Set while the lock is on but open.
    pub open_until: Option<i64>,
    pub owner: Option<Owner>,
    pub has_passcode: bool,
    /// Set while no passcode is accepted after too many wrong ones.
    pub wait_until: Option<i64>,
    /// The lock cannot be read, so it counts as on.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// A moment on both clocks. The one that cannot be set decides.
#[derive(Debug, Clone, Copy)]
struct Until {
    utc: i64,
    up: i64,
}

impl Until {
    fn after(now: Now, secs: i64) -> Self {
        Self { utc: now.utc + secs, up: now.up + secs }
    }

    fn left(self, now: Now) -> i64 {
        (self.up - now.up).max(0)
    }

    /// The moment in Unix time, also after the clock was set. `None` when it has passed.
    fn shown(self, now: Now) -> Option<i64> {
        let left = self.left(now);
        let utc = now.utc + left;
        // The two clocks do not tick at the same instant. The answer must not flicker.
        (left > 0).then_some(if (utc - self.utc).abs() <= 2 { self.utc } else { utc })
    }
}

#[derive(Clone)]
struct On {
    saved: Saved,
    /// Wrong tries are not on the disk yet.
    unsaved: bool,
    open: Option<Until>,
    /// Until then a passcode can be chosen without knowing the old one.
    grant: Option<Until>,
    wait: Option<Until>,
}

impl On {
    fn new(saved: Saved, now: Now) -> Self {
        // Not longer than it can have been, in case the clock was set back.
        let left = (saved.wait_until - now.utc).min(wait_after(saved.wrong));
        let wait = (left > 0).then(|| Until::after(now, left));
        Self { saved, unsaved: false, open: None, grant: None, wait }
    }

    fn is_open(&self, now: Now) -> bool {
        self.open.is_some_and(|until| until.left(now) > 0)
    }

    fn forgive(&mut self) {
        (self.saved.wrong, self.saved.wait_until, self.wait) = (0, 0, None);
    }
}

enum State {
    Off,
    On(Box<On>),
    Unreadable(String),
}

struct Waiting {
    challenge: Challenge,
    private: EphemeralPrivateKey,
    until: Until,
}

struct Inner {
    state: State,
    /// Empty whenever the lock is turned on or off, so none of them outlives the lock it is for.
    challenges: VecDeque<Waiting>,
}

pub struct Lock {
    host: Box<dyn Host>,
    /// Held during a whole change, so that no wrong try is forgotten.
    changing: Mutex<()>,
    /// Held only for a moment. Checking a passcode is slow and must not hold up others.
    inner: Mutex<Inner>,
}

type Answer<T = ()> = Result<T, String>;

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

fn damaged(error: &str) -> String {
    format!("{error} An administrator can remove the lock with: sudo nettle lock off")
}

impl Lock {
    pub fn new(host: Box<dyn Host>) -> Self {
        let state = State::Unreadable("The lock was not read yet.".into());
        let lock = Self { host, changing: Mutex::default(), inner: Mutex::new(Inner { state, challenges: VecDeque::new() }) };
        if let State::Unreadable(error) = &lock.inner().state {
            tracing::error!(error, "Nettle counts as locked");
        }
        lock
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        let mut inner = hold(&self.inner);
        // Perhaps it can be read by now.
        if matches!(inner.state, State::Unreadable(_)) {
            inner.state = match self.host.load() {
                Ok(None) => State::Off,
                Ok(Some(saved)) => State::On(Box::new(On::new(saved, self.host.now()))),
                Err(error) => State::Unreadable(error),
            };
        }
        inner
    }

    fn set(&self, state: State) {
        let mut inner = hold(&self.inner);
        inner.state = state;
        inner.challenges.clear();
    }

    fn current(&self) -> Answer<On> {
        match &self.inner().state {
            State::Off => Err(NOT_ON.into()),
            State::On(on) => Ok((**on).clone()),
            State::Unreadable(error) => Err(damaged(error)),
        }
    }

    /// Changes a lock that is on, with `changing` held. `change` decides what is saved, also when it
    /// refuses. Nothing counts before it is on the disk, except wrong tries.
    fn update<T>(&self, _changing: &MutexGuard<'_, ()>, change: impl FnOnce(&mut On) -> Answer<T>) -> Answer<T> {
        let before = self.current()?;
        let mut on = before.clone();
        let mut result = change(&mut on);
        if on.saved != before.saved {
            match self.host.save(Some(&on.saved)) {
                Ok(()) => on.unsaved = false,
                Err(error) => {
                    let (wrong, wait_until, wait) = (on.saved.wrong, on.saved.wait_until, on.wait);
                    on = before;
                    if wrong > on.saved.wrong {
                        (on.saved.wrong, on.saved.wait_until, on.wait) = (wrong, wait_until, wait);
                        on.unsaved = true;
                    }
                    result = Err(error);
                }
            }
        }
        hold(&self.inner).state = State::On(Box::new(on));
        result
    }

    pub fn status(&self) -> Status {
        let now = self.host.now();
        let off = Status { available: true, ..Status::default() };
        match &self.inner().state {
            State::Off => off,
            State::Unreadable(error) => Status { locked: true, error: Some(damaged(error)), ..off },
            State::On(on) => Status {
                locked: true,
                open_until: on.open.and_then(|until| until.shown(now)),
                owner: on.saved.owner.clone(),
                has_passcode: on.saved.passcode.is_some(),
                wait_until: on.wait.and_then(|until| until.shown(now)),
                ..off
            },
        }
    }

    /// Whether changes are refused now. A lock that cannot be read counts as on.
    pub fn is_closed(&self) -> bool {
        match &self.inner().state {
            State::Off => false,
            State::On(on) => !on.is_open(self.host.now()),
            State::Unreadable(_) => true,
        }
    }

    /// Only for an administrator. Replaces a lock that is on, and also a damaged one. With `grant`,
    /// a passcode can be chosen for a short time, as after [`Lock::grant`].
    pub fn turn_on(&self, owner: Option<Owner>, grant: bool) -> Answer {
        if grant && owner.is_some() {
            return Err("The PC that manages the lock sets its passcode, so it cannot be chosen here.".into());
        }
        let _changing = hold(&self.changing);
        let seed = to_hex(&random::<32>().map_err(|_| NO_RANDOM)?);
        let saved = Saved { owner, passcode: None, wrong: 0, wait_until: 0, seed };
        self.host.save(Some(&saved))?;
        let now = self.host.now();
        let mut on = On::new(saved, now);
        on.grant = grant.then(|| Until::after(now, GRANT_SECS));
        self.set(State::On(Box::new(on)));
        Ok(())
    }

    /// Only for an administrator: lets the next passcode be chosen without the old one.
    pub fn grant(&self) -> Answer {
        let now = self.host.now();
        self.update(&hold(&self.changing), |on| {
            on.forgive();
            on.grant = Some(Until::after(now, GRANT_SECS));
            Ok(())
        })
    }

    pub fn open(&self, admin: bool, passcode: Option<&str>) -> Answer {
        self.update(&hold(&self.changing), |on| {
            if !admin {
                self.check(on, passcode.ok_or("Enter the passcode, or ask an administrator.")?)?;
            }
            on.open = Some(Until::after(self.host.now(), OPEN_SECS));
            Ok(())
        })
    }

    /// Tells whether it was open.
    pub fn close(&self) -> Answer<bool> {
        let now = self.host.now();
        self.update(&hold(&self.changing), |on| Ok(on.open.take().is_some_and(|until| until.left(now) > 0)))
    }

    pub fn remove(&self, admin: bool, passcode: Option<&str>) -> Answer {
        let changing = hold(&self.changing);
        if admin {
            // Also a damaged one.
            if matches!(self.inner().state, State::Off) {
                return Err(NOT_ON.into());
            }
        } else {
            self.update(&changing, |on| self.check(on, passcode.ok_or("Enter the passcode, or ask an administrator.")?))?;
        }
        self.host.save(None)?;
        self.set(State::Off);
        Ok(())
    }

    /// Needs the old passcode, or an administrator who allowed it a moment ago. That the lock is open
    /// is not enough. Tells whether the passcode is another one now.
    pub fn choose_passcode(&self, admin: bool, new: Option<&str>, old: Option<&str>) -> Answer<bool> {
        new.map_or(Ok(()), check_length)?;
        self.update(&hold(&self.changing), |on| {
            let granted = on.grant.is_some_and(|until| until.left(self.host.now()) > 0);
            match old {
                _ if admin => on.forgive(),
                Some(old) => self.check(on, old)?,
                None if granted => {}
                None => return Err("Enter the old passcode, or ask an administrator.".into()),
            }
            let had_one = on.saved.passcode.is_some();
            on.saved.passcode = new.map(scramble).transpose()?;
            on.grant = None;
            Ok(had_one || new.is_some())
        })
    }

    /// Something for the managing PC to sign.
    pub fn challenge(&self) -> Answer<Challenge> {
        let now = self.host.now();
        let mut inner = self.inner();
        let seed = match &inner.state {
            State::On(on) if on.saved.owner.is_some() => from_hex::<32>(&on.saved.seed),
            State::Unreadable(error) => return Err(damaged(error)),
            _ => return Err(NO_OWNER.into()),
        };
        let (challenge, private) = Challenge::new(&seed.ok_or("The lock on that PC is damaged.")?).map_err(|_| NO_RANDOM)?;
        let waiting = &mut inner.challenges;
        waiting.retain(|w| w.until.left(now) > 0);
        if waiting.len() >= MAX_CHALLENGES {
            waiting.pop_front();
        }
        waiting.push_back(Waiting { challenge: challenge.clone(), private, until: Until::after(now, CHALLENGE_SECS) });
        Ok(challenge)
    }

    /// Checks that the managing PC signed this command just now. Each challenge works once.
    pub fn check_signed(&self, command: &str, nonce: &str, signature: &str) -> Answer<Signed> {
        let now = self.host.now();
        let (owner, seed, waiting) = {
            let mut inner = self.inner();
            let (owner, seed) = match &inner.state {
                State::On(on) => (on.saved.owner.clone().ok_or(NO_OWNER)?, on.saved.seed.clone()),
                State::Off => return Err(NO_OWNER.into()),
                State::Unreadable(error) => return Err(damaged(error)),
            };
            let at = inner.challenges.iter().position(|w| w.challenge.nonce == nonce && w.until.left(now) > 0);
            (owner, seed, at.and_then(|at| inner.challenges.remove(at)).ok_or(LATE)?)
        };
        verify_command(&owner.id, &waiting.challenge.service, nonce, command, signature)
            .map_err(|_| format!("{LOCKED} Only {} can change it.", owner.name))?;
        Ok(Signed { owner: owner.name, seed, nonce: nonce.into(), private: waiting.private })
    }

    pub fn choose_passcode_signed(&self, signed: Signed, sealed: Option<&Sealed>) -> Answer {
        let new = sealed.map(|s| open(signed.private, &signed.nonce, s)).transpose().map_err(|_| "The passcode could not be read.")?;
        new.as_deref().map_or(Ok(()), check_length)?;
        self.update(&hold(&self.changing), |on| {
            is_for(&signed.seed, on)?;
            on.saved.passcode = new.as_deref().map(scramble).transpose()?;
            on.forgive();
            (on.open, on.grant) = (None, None);
            Ok(())
        })
    }

    pub fn remove_signed(&self, signed: Signed) -> Answer {
        let changing = hold(&self.changing);
        self.update(&changing, |on| is_for(&signed.seed, on))?;
        self.host.save(None)?;
        self.set(State::Off);
        Ok(())
    }

    /// Every try is on the disk before the next one is looked at, also when the disk is full.
    fn check(&self, on: &mut On, passcode: &str) -> Answer {
        if on.unsaved {
            self.host.save(Some(&on.saved))?;
            on.unsaved = false;
        }
        check_passcode(on, passcode, self.host.now())
    }
}

/// Proof that a command came from the managing PC.
pub struct Signed {
    /// The name of that PC.
    pub owner: String,
    /// Of the lock that it is for.
    seed: String,
    nonce: String,
    private: EphemeralPrivateKey,
}

/// An administrator may have turned the lock off and on again after the signature was checked.
fn is_for(seed: &str, on: &On) -> Answer {
    if on.saved.seed == seed { Ok(()) } else { Err(LATE.into()) }
}

fn check_length(passcode: &str) -> Answer {
    let length = passcode.chars().count();
    if length < MIN_PASSCODE {
        return Err(format!("The passcode needs at least {MIN_PASSCODE} characters."));
    }
    if length > MAX_PASSCODE {
        return Err(format!("The passcode can have at most {MAX_PASSCODE} characters."));
    }
    Ok(())
}

fn scramble(passcode: &str) -> Answer<Passcode> {
    let salt = random::<16>().map_err(|_| NO_RANDOM)?;
    let mut hash = [0; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, rounds(ROUNDS)?, &salt, passcode.as_bytes(), &mut hash);
    Ok(Passcode { salt: to_hex(&salt), hash: to_hex(&hash), rounds: ROUNDS })
}

fn rounds(count: u32) -> Answer<std::num::NonZeroU32> {
    count.try_into().map_err(|_| "The saved passcode is damaged.".into())
}

/// After a few wrong tries every further one costs a longer wait.
fn wait_after(wrong: u32) -> i64 {
    match wrong.checked_sub(FREE_TRIES) {
        None => 0,
        Some(more) => (60i64 << more.min(16)).min(MAX_WAIT_SECS),
    }
}

fn check_passcode(on: &mut On, passcode: &str, now: Now) -> Answer {
    let saved = on.saved.passcode.as_ref().ok_or("No passcode is set. Ask an administrator.")?;
    let left = on.wait.map_or(0, |until| until.left(now));
    if left > 0 {
        return Err(format!("Too many wrong tries. Wait {}.", in_words(left)));
    }
    let damaged = "The saved passcode is damaged.";
    let salt = from_hex::<16>(&saved.salt).ok_or(damaged)?;
    let hash = from_hex::<32>(&saved.hash).ok_or(damaged)?;
    let tried = &passcode.as_bytes()[..passcode.len().min(MAX_PASSCODE * 4)];
    if pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, rounds(saved.rounds)?, &salt, tried, &hash).is_ok() {
        on.forgive();
        return Ok(());
    }
    on.saved.wrong = on.saved.wrong.saturating_add(1);
    let wait = wait_after(on.saved.wrong);
    if wait == 0 {
        return Err("Wrong passcode.".into());
    }
    let until = Until::after(now, wait);
    (on.saved.wait_until, on.wait) = (until.utc, Some(until));
    tracing::warn!(tries = on.saved.wrong, "Too many wrong passcodes for the lock");
    Err(format!("Wrong passcode. Wait {} before the next try.", in_words(wait)))
}

fn in_words(secs: i64) -> String {
    match (secs + 59) / 60 {
        1 => "1 minute".into(),
        minutes => format!("{minutes} minutes"),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nettle_lock::{command_message, seal};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::sync::Arc;

    /// A disk and two clocks.
    pub struct Computer {
        file: Result<Option<String>, String>,
        full: bool,
        now: Now,
    }

    #[derive(Clone)]
    pub struct Memory(Arc<Mutex<Computer>>);
    impl Default for Memory {
        fn default() -> Self {
            Self(Arc::new(Mutex::new(Computer { file: Ok(None), full: false, now: Now { utc: 1_800_000_000, up: 100 } })))
        }
    }
    impl Host for Memory {
        fn load(&self) -> Result<Option<Saved>, String> {
            let text = hold(&self.0).file.clone()?;
            text.map(|t| serde_json::from_str(&t).map_err(|e| e.to_string())).transpose()
        }
        fn save(&self, saved: Option<&Saved>) -> Result<(), String> {
            let mut computer = hold(&self.0);
            if computer.full {
                return Err("The disk is full.".into());
            }
            computer.file = Ok(saved.map(|s| serde_json::to_string(s).unwrap()));
            Ok(())
        }
        fn now(&self) -> Now {
            hold(&self.0).now
        }
    }
    impl Memory {
        fn later(&self, secs: i64) {
            let now = &mut hold(&self.0).now;
            *now = Now { utc: now.utc + secs, up: now.up + secs };
        }
        fn set_clock(&self, secs: i64) {
            hold(&self.0).now.utc += secs;
        }
        fn set_file(&self, file: Result<Option<&str>, &str>) {
            hold(&self.0).file = file.map(|t| t.map(String::from)).map_err(String::from);
        }
        fn file(&self) -> Option<String> {
            hold(&self.0).file.clone().unwrap()
        }
        fn is_full(&self, full: bool) {
            hold(&self.0).full = full;
        }
        fn start(&self) -> Lock {
            Lock::new(Box::new(self.clone()))
        }
    }

    /// The PC that manages this one.
    pub struct Manager(Ed25519KeyPair);
    impl Manager {
        pub fn new(seed: u8) -> Self {
            Self(Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap())
        }
        pub fn owner(&self, name: &str) -> Option<Owner> {
            Some(Owner { id: to_hex(self.0.public_key().as_ref()), name: name.into() })
        }
        pub fn sign(&self, challenge: &Challenge, command: &str) -> String {
            to_hex(self.0.sign(&command_message(&challenge.service, &challenge.nonce, command).unwrap()).as_ref())
        }
        fn proof(&self, lock: &Lock) -> (Signed, Challenge) {
            let challenge = lock.challenge().unwrap();
            (lock.check_signed("x", &challenge.nonce, &self.sign(&challenge, "x")).unwrap(), challenge)
        }
    }

    fn locked(owner: Option<Owner>) -> (Lock, Memory) {
        let memory = Memory::default();
        let lock = memory.start();
        lock.turn_on(owner, false).unwrap();
        (lock, memory)
    }

    fn with_passcode() -> (Lock, Memory) {
        let memory = Memory::default();
        let lock = memory.start();
        lock.turn_on(None, true).unwrap();
        assert_eq!(lock.choose_passcode(false, Some("secret1"), None), Ok(true));
        (lock, memory)
    }

    fn try_it(lock: &Lock, passcode: &str) -> Answer {
        lock.open(false, Some(passcode))
    }

    #[test]
    fn is_off_until_an_administrator_turns_it_on() {
        let memory = Memory::default();
        let lock = memory.start();
        assert_eq!(lock.status(), Status { available: true, ..Default::default() });
        assert!(!lock.is_closed());
        // Nothing else turns it on, or prepares a passcode for later.
        for refused in [
            lock.choose_passcode(true, Some("secret1"), None).map(|_| ()),
            lock.open(true, None),
            lock.close().map(|_| ()),
            lock.remove(true, None),
            lock.grant(),
        ] {
            assert_eq!(refused, Err(NOT_ON.into()));
        }
        assert!(lock.challenge().is_err() && memory.file().is_none());

        lock.turn_on(None, false).unwrap();
        assert!(lock.is_closed() && lock.status().locked);
        lock.open(true, None).unwrap();
        assert!(!lock.is_closed());
        memory.later(OPEN_SECS - 1);
        assert!(!lock.is_closed());
        memory.later(1);
        assert!(lock.is_closed() && lock.status().open_until.is_none());
        lock.remove(true, None).unwrap();
        assert!(!lock.is_closed() && memory.file().is_none());
    }

    #[test]
    fn counts_as_locked_if_it_cannot_be_read() {
        let memory = Memory::default();
        for file in [Err("no access"), Ok(Some("")), Ok(Some("{}")), Ok(Some("null")), Ok(Some(r#"{"seed":1}"#))] {
            memory.set_file(file);
            let lock = memory.start();
            let status = lock.status();
            assert!(lock.is_closed() && status.available && status.locked && status.error.unwrap().contains("sudo nettle lock off"));
            assert!(try_it(&lock, "secret1").is_err() && lock.close().is_err() && lock.challenge().is_err());
            assert!(lock.remove(false, Some("x")).is_err() && lock.open(true, None).is_err());
            assert!(memory.start().is_closed(), "nothing replaced it");
            lock.remove(true, None).unwrap();
            assert!(!lock.is_closed() && !memory.start().is_closed());
        }
        // A disk that had a bad moment.
        let (_, memory) = with_passcode();
        let file = memory.file();
        memory.set_file(Err("I/O error"));
        let lock = memory.start();
        assert!(lock.is_closed());
        memory.set_file(Ok(file.as_deref()));
        assert_eq!(lock.status().error, None);
        try_it(&lock, "secret1").unwrap();
    }

    #[test]
    fn a_passcode_opens_it_for_ten_minutes() {
        let (lock, memory) = with_passcode();
        assert!(lock.is_closed() && lock.status().has_passcode);
        assert!(!memory.file().unwrap().contains("secret1"));
        assert_eq!(try_it(&lock, "secret2").unwrap_err(), "Wrong passcode.");
        assert!(lock.open(false, None).is_err() && lock.is_closed());
        try_it(&lock, "secret1").unwrap();
        assert!(!lock.is_closed());
        assert_eq!(lock.status().open_until, Some(1_800_000_000 + OPEN_SECS));
        assert_eq!((lock.close(), lock.close()), (Ok(true), Ok(false)));
        assert!(lock.is_closed());
        try_it(&lock, "secret1").unwrap();
        memory.later(OPEN_SECS);
        assert!(lock.is_closed());
    }

    #[test]
    fn nobody_gains_time_by_setting_the_clock_or_by_a_restart() {
        let (lock, memory) = with_passcode();
        try_it(&lock, "secret1").unwrap();
        memory.set_clock(-86_400);
        memory.later(OPEN_SECS - 5);
        assert!(!lock.is_closed());
        assert_eq!(lock.status().open_until, Some(memory.now().utc + 5));
        assert!(memory.start().is_closed(), "a restart closes it");
        memory.later(5);
        assert!(lock.is_closed());

        lock.grant().unwrap();
        memory.set_clock(-86_400);
        assert!(memory.start().choose_passcode(false, Some("mine123"), None).is_err());
        memory.later(GRANT_SECS);
        assert!(lock.choose_passcode(false, Some("mine123"), None).is_err());

        for _ in 0..FREE_TRIES {
            let _ = try_it(&lock, "wrong12");
        }
        memory.set_clock(10 * 86_400);
        assert!(try_it(&lock, "secret1").unwrap_err().contains("Too many"));
        // Set back, the wait is not longer than it was.
        memory.set_clock(-20 * 86_400);
        let lock = memory.start();
        assert!(try_it(&lock, "secret1").unwrap_err().contains("Wait 1 minute"));
        memory.later(60);
        try_it(&lock, "secret1").unwrap();
    }

    #[test]
    fn being_open_is_not_enough_to_change_the_passcode_or_remove_the_lock() {
        let (lock, memory) = with_passcode();
        try_it(&lock, "secret1").unwrap();
        assert!(lock.choose_passcode(false, Some("mine123"), None).is_err());
        assert!(lock.choose_passcode(false, None, None).is_err());
        assert!(lock.choose_passcode(false, Some("mine123"), Some("wrong12")).is_err());
        assert!(lock.remove(false, Some("wrong12")).is_err() && lock.remove(false, None).is_err());
        assert!(lock.status().locked);
        lock.choose_passcode(false, Some("mine123"), Some("secret1")).unwrap();
        lock.remove(false, Some("mine123")).unwrap();
        assert!(!lock.is_closed() && memory.file().is_none());
    }

    #[test]
    fn an_administrator_allows_one_new_passcode_for_a_short_time() {
        let (lock, memory) = with_passcode();
        assert!(lock.choose_passcode(false, Some("again12"), None).is_err(), "the first one used up the permission");
        lock.grant().unwrap();
        assert!(lock.choose_passcode(false, Some("12345"), None).unwrap_err().contains("at least 6"));
        assert!(lock.choose_passcode(false, Some(&"é".repeat(129)), None).unwrap_err().contains("at most 128"));
        lock.choose_passcode(false, Some("second2"), None).unwrap();
        assert!(lock.choose_passcode(false, Some("third33"), None).is_err());
        lock.grant().unwrap();
        memory.later(GRANT_SECS);
        assert!(lock.choose_passcode(false, Some("third33"), None).is_err());
        try_it(&lock, "second2").unwrap();
        // The administrator needs no permission, and ends one that is not used.
        lock.grant().unwrap();
        assert_eq!(lock.choose_passcode(true, None, None), Ok(true));
        assert_eq!(lock.choose_passcode(true, None, None), Ok(false));
        assert!(lock.choose_passcode(false, Some("third33"), None).is_err());
        assert!(!lock.status().has_passcode);
    }

    #[test]
    fn a_new_lock_allows_a_passcode_only_if_that_was_asked_for() {
        let main = Manager::new(1);
        for owner in [None, main.owner("Main PC")] {
            let (lock, _) = locked(owner);
            assert!(lock.choose_passcode(false, Some("mine123"), None).is_err());
            assert!(lock.choose_passcode(false, None, None).is_err() && !lock.status().has_passcode);
        }
        let (lock, memory) = locked(None);
        lock.turn_on(None, true).unwrap();
        lock.choose_passcode(false, Some("secret1"), None).unwrap();
        assert!(lock.choose_passcode(false, Some("mine123"), None).is_err(), "once");
        // Replacing the lock ends a permission that was not used.
        lock.turn_on(None, true).unwrap();
        lock.turn_on(None, false).unwrap();
        assert!(lock.choose_passcode(false, Some("mine123"), None).is_err());
        // Refused before anything changes.
        let file = memory.file();
        assert!(lock.turn_on(main.owner("Main PC"), true).is_err());
        assert_eq!(memory.file(), file);
    }

    #[test]
    fn guessing_takes_longer_and_longer_also_after_a_restart() {
        let (lock, memory) = with_passcode();
        for _ in 0..FREE_TRIES - 1 {
            assert_eq!(try_it(&lock, "wrong12").unwrap_err(), "Wrong passcode.");
        }
        let lock = memory.start();
        assert!(try_it(&lock, "wrong12").unwrap_err().contains("Wait 1 minute"));
        let lock = memory.start();
        // Not even the right one is checked now, on any way that takes a passcode.
        for refused in [
            try_it(&lock, "secret1"),
            lock.remove(false, Some("secret1")),
            lock.choose_passcode(false, None, Some("secret1")).map(|_| ()),
        ] {
            assert!(refused.unwrap_err().contains("Too many"));
        }
        assert_eq!(lock.status().wait_until, Some(memory.now().utc + 60));
        lock.open(true, None).unwrap();
        lock.close().unwrap();
        memory.later(60);
        assert!(try_it(&lock, "wrong12").unwrap_err().contains("Wait 2 minutes"));
        for _ in 0..20 {
            memory.later(MAX_WAIT_SECS);
            let _ = try_it(&lock, "wrong12");
        }
        assert_eq!(lock.status().wait_until, Some(memory.now().utc + MAX_WAIT_SECS));
        assert_eq!(wait_after(u32::MAX), MAX_WAIT_SECS);
        memory.later(MAX_WAIT_SECS);
        try_it(&lock, "secret1").unwrap();
        assert!(memory.file().unwrap().contains(r#""wrong":0"#));
    }

    #[test]
    fn a_full_disk_gives_no_free_tries_and_no_change_that_would_be_lost() {
        let (lock, memory) = with_passcode();
        memory.is_full(true);
        assert_eq!(try_it(&lock, "wrong12").unwrap_err(), "The disk is full.");
        assert_eq!(try_it(&lock, "secret1").unwrap_err(), "The disk is full.", "not even looked at");
        assert!(lock.is_closed());
        assert!(lock.choose_passcode(true, Some("second2"), None).is_err() && lock.remove(true, None).is_err());
        assert!(lock.is_closed() && lock.status().has_passcode);
        lock.open(true, None).unwrap();
        lock.close().unwrap();
        memory.is_full(false);
        for _ in 0..FREE_TRIES - 1 {
            assert!(try_it(&lock, "second2").is_err());
        }
        assert!(try_it(&lock, "secret1").unwrap_err().contains("Too many"), "the first one was counted");
        assert!(memory.start().status().wait_until.is_some());
    }

    #[test]
    fn tries_at_the_same_time_are_all_counted() {
        let (lock, _) = with_passcode();
        let answers: Vec<String> = std::thread::scope(|scope| {
            let tries: Vec<_> = (0..20).map(|_| scope.spawn(|| try_it(&lock, "wrong12").unwrap_err())).collect();
            tries.into_iter().map(|t| t.join().unwrap()).collect()
        });
        assert_eq!(answers.iter().filter(|a| a.starts_with("Wrong")).count(), FREE_TRIES as usize);
        assert!(try_it(&lock, "secret1").is_err());
    }

    #[test]
    fn takes_each_signed_command_once_and_only_from_the_managing_pc() {
        let (main, child) = (Manager::new(1), Manager::new(2));
        let (lock, memory) = locked(main.owner("Main PC"));
        assert_eq!(lock.status().owner, main.owner("Main PC"));

        let challenge = lock.challenge().unwrap();
        challenge.verify().unwrap();
        let forged = lock.check_signed("off", &challenge.nonce, &child.sign(&challenge, "off"));
        assert!(forged.err().unwrap().contains("Only Main PC"));
        // The wrong signature used it up.
        assert!(lock.check_signed("off", &challenge.nonce, &main.sign(&challenge, "off")).is_err());

        let challenge = lock.challenge().unwrap();
        assert!(lock.check_signed("unblock", &challenge.nonce, &main.sign(&challenge, "block")).is_err());
        let challenge = lock.challenge().unwrap();
        let signature = main.sign(&challenge, "block");
        assert!(lock.check_signed("block", &challenge.nonce, &signature).is_ok());
        assert!(lock.check_signed("block", &challenge.nonce, &signature).is_err());

        let challenge = lock.challenge().unwrap();
        memory.set_clock(-86_400);
        memory.later(CHALLENGE_SECS);
        assert!(lock.check_signed("block", &challenge.nonce, &main.sign(&challenge, "block")).is_err());
        let challenge = lock.challenge().unwrap();
        assert!(memory.start().check_signed("block", &challenge.nonce, &main.sign(&challenge, "block")).is_err());
        for _ in 0..3 * MAX_CHALLENGES {
            lock.challenge().unwrap();
        }
        assert_eq!(hold(&lock.inner).challenges.len(), MAX_CHALLENGES);
    }

    #[test]
    fn a_command_for_an_earlier_lock_does_nothing() {
        let main = Manager::new(1);
        let (lock, memory) = locked(main.owner("Main PC"));
        let challenge = lock.challenge().unwrap();
        let (proof, _) = main.proof(&lock);
        let (other, for_other) = main.proof(&lock);
        lock.turn_on(main.owner("Main PC"), false).unwrap();
        assert!(lock.check_signed("off", &challenge.nonce, &main.sign(&challenge, "off")).is_err());
        assert!(lock.remove_signed(proof).is_err() && lock.status().locked);
        let sealed = seal(&for_other, "secret1").unwrap();
        assert!(lock.choose_passcode_signed(other, Some(&sealed)).is_err() && !lock.status().has_passcode);
        // The managing PC sees that it is another lock.
        assert_ne!(lock.challenge().unwrap().service, challenge.service);
        let before = lock.challenge().unwrap().service;
        assert_eq!(memory.start().challenge().unwrap().service, before);
    }

    #[test]
    fn the_managing_pc_sets_the_passcode_and_removes_the_lock() {
        let main = Manager::new(1);
        let (lock, memory) = locked(main.owner("Main PC"));
        assert!(try_it(&lock, "").unwrap_err().contains("No passcode"));
        let signed = |passcode: &str| {
            let (proof, challenge) = main.proof(&lock);
            (proof, seal(&challenge, passcode).unwrap())
        };
        let (proof, sealed) = signed("short");
        assert!(lock.choose_passcode_signed(proof, Some(&sealed)).unwrap_err().contains("at least"));
        let (proof, sealed) = signed("secret1");
        lock.choose_passcode_signed(proof, Some(&sealed)).unwrap();
        try_it(&lock, "secret1").unwrap();
        // A passcode that was encrypted for another command cannot be used again.
        assert!(lock.choose_passcode_signed(signed("another").0, Some(&sealed)).is_err());
        lock.grant().unwrap();
        lock.choose_passcode_signed(signed("another").0, None).unwrap();
        assert!(!lock.status().has_passcode && lock.is_closed());
        assert!(lock.choose_passcode(false, Some("mine123"), None).is_err(), "it also ends a permission given here");
        lock.remove_signed(signed("another").0).unwrap();
        assert!(!lock.is_closed() && memory.file().is_none());
    }
}
