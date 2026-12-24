// SPDX-License-Identifier: GPL-3.0-or-later

//! The lock: while it is on, the user of this PC can look at everything but change nothing.
//!
//! It is kept in the registry, where only administrators and this service can read or change it.
//! Three things open it: a command signed by the PC that manages this one, the passcode, or a
//! Windows administrator, who runs `nettle-service lock ...` and so writes the registry directly.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use nettle_lock::{from_hex, open, random, to_hex, verify_command, Challenge, Sealed, LOCKED, MAX_PASSCODE, MIN_PASSCODE};
use ring::agreement::EphemeralPrivateKey;
use ring::pbkdf2;
use serde::{Deserialize, Serialize};

use crate::runner::now_utc_secs;

/// How long Nettle stays open after a passcode or an administrator opened it.
pub const OPEN_SECS: i64 = 600;
/// How long an administrator's permission to choose a passcode lasts.
const GRANT_SECS: i64 = 120;
const CHALLENGE_TIME: Duration = Duration::from_secs(60);
const MAX_CHALLENGES: usize = 32;
const FREE_TRIES: u32 = 5;
const MAX_WAIT_SECS: i64 = 3600;
const ROUNDS: u32 = if cfg!(test) { 1000 } else { 600_000 };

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

/// Everything about a lock that is on. No state means that it is off.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct State {
    owner: Option<Owner>,
    passcode: Option<Passcode>,
    #[serde(default)]
    open_until: i64,
    /// Until then a passcode can be chosen without knowing the old one.
    #[serde(default)]
    grant_until: i64,
    #[serde(default)]
    wrong: u32,
    #[serde(default)]
    wait_until: i64,
    /// The secret key of this service, for the PC that manages this one to recognize it.
    seed: String,
}

impl State {
    fn new(owner: Option<Owner>) -> Result<Self, String> {
        Ok(Self {
            owner,
            passcode: None,
            open_until: 0,
            grant_until: 0,
            wrong: 0,
            wait_until: 0,
            seed: to_hex(&random::<32>().map_err(|_| NO_RANDOM)?),
        })
    }
}

const NO_RANDOM: &str = "Windows gave no random numbers.";

pub trait Store: Send + Sync {
    fn load(&self) -> Result<Option<State>, String>;
    /// `None` removes the lock.
    fn save(&self, state: Option<&State>) -> Result<(), String>;
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Status {
    /// The portable app stops when its window closes, so it cannot be locked.
    pub available: bool,
    pub locked: bool,
    /// Set while the lock is on but open.
    pub open_until: Option<i64>,
    pub owner: Option<Owner>,
    pub has_passcode: bool,
    /// Set while no passcode is accepted after too many wrong ones.
    pub wait_until: Option<i64>,
}

struct Waiting {
    challenge: Challenge,
    private: EphemeralPrivateKey,
    made: Instant,
}

pub struct Lock {
    store: Option<Box<dyn Store>>,
    /// Held for every read and write, so that no wrong try is forgotten.
    changing: Mutex<()>,
    challenges: Mutex<VecDeque<Waiting>>,
}

type Answer<T = ()> = Result<T, String>;

fn hold<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|e| e.into_inner())
}

impl Lock {
    /// `None` for the portable app.
    pub fn new(store: Option<Box<dyn Store>>) -> Self {
        Self { store, changing: Mutex::default(), challenges: Mutex::default() }
    }

    fn load(&self) -> Answer<Option<State>> {
        self.store.as_ref().map_or(Ok(None), |s| s.load())
    }

    /// Changes a lock that is on. `change` decides what is saved, also when it refuses.
    fn update<T>(&self, change: impl FnOnce(&mut State) -> Answer<T>) -> Answer<T> {
        let _one_at_a_time = hold(&self.changing);
        let (Some(store), Some(mut state)) = (&self.store, self.load()?) else { return Err("The lock is not on.".into()) };
        let before = state.clone();
        let result = change(&mut state);
        if state != before {
            store.save(Some(&state))?;
        }
        result
    }

    fn remove(&self, allowed: impl FnOnce(&mut State) -> Answer) -> Answer {
        self.update(allowed)?;
        let _one_at_a_time = hold(&self.changing);
        self.store.as_ref().map_or(Ok(()), |s| s.save(None))
    }

    pub fn status(&self) -> Answer<Status> {
        let now = now_utc_secs();
        let later = |time: i64| (time > now).then_some(time);
        Ok(match self.load()? {
            None => Status { available: self.store.is_some(), ..Default::default() },
            Some(s) => Status {
                available: true,
                locked: true,
                open_until: later(s.open_until),
                owner: s.owner,
                has_passcode: s.passcode.is_some(),
                wait_until: later(s.wait_until),
            },
        })
    }

    /// Whether changes are refused now. A lock that cannot be read counts as on.
    pub fn is_closed(&self) -> bool {
        match self.load() {
            Ok(state) => state.is_some_and(|s| s.open_until <= now_utc_secs()),
            Err(error) => {
                tracing::error!(error, "The lock could not be read");
                true
            }
        }
    }

    /// Something for the managing PC to sign.
    pub fn challenge(&self) -> Answer<Challenge> {
        let state = self.load()?.filter(|s| s.owner.is_some()).ok_or("No other PC manages this one.")?;
        let seed = from_hex::<32>(&state.seed).ok_or("The lock on that PC is damaged.")?;
        let (challenge, private) = Challenge::new(&seed).map_err(|_| NO_RANDOM)?;
        let mut waiting = hold(&self.challenges);
        waiting.retain(|w| w.made.elapsed() < CHALLENGE_TIME);
        if waiting.len() >= MAX_CHALLENGES {
            waiting.pop_front();
        }
        waiting.push_back(Waiting { challenge: challenge.clone(), private, made: Instant::now() });
        Ok(challenge)
    }

    /// Checks that the managing PC signed this command just now. Each challenge works once.
    pub fn check_signed(&self, command: &str, nonce: &str, signature: &str) -> Answer<Signed> {
        let owner = self.load()?.and_then(|s| s.owner).ok_or("No other PC manages this one.")?;
        let waiting = {
            let mut all = hold(&self.challenges);
            let at = all.iter().position(|w| w.challenge.nonce == nonce && w.made.elapsed() < CHALLENGE_TIME);
            at.and_then(|at| all.remove(at)).ok_or("This took too long. Try again.")?
        };
        verify_command(&owner.id, &waiting.challenge.service, nonce, command, signature)
            .map_err(|_| format!("{LOCKED} Only {} can change it.", owner.name))?;
        Ok(Signed { nonce: nonce.into(), private: waiting.private })
    }

    pub fn open_with_passcode(&self, passcode: &str) -> Answer {
        self.update(|state| {
            check_passcode(state, passcode)?;
            state.open_until = now_utc_secs() + OPEN_SECS;
            Ok(())
        })
    }

    pub fn close(&self) -> Answer {
        self.update(|state| {
            state.open_until = 0;
            Ok(())
        })
    }

    pub fn remove_with_passcode(&self, passcode: &str) -> Answer {
        self.remove(|state| check_passcode(state, passcode))
    }

    /// Needs the old passcode, or an administrator who allowed it a moment ago.
    pub fn choose_passcode(&self, new: Option<&str>, old: Option<&str>) -> Answer {
        self.update(|state| {
            let new = new.map(scramble).transpose()?;
            if let Some(old) = old {
                check_passcode(state, old)?;
            } else if state.grant_until <= now_utc_secs() {
                return Err("Enter the old passcode, or ask a Windows administrator.".into());
            }
            state.grant_until = 0;
            state.passcode = new;
            Ok(())
        })
    }

    pub fn choose_passcode_signed(&self, signed: Signed, sealed: Option<&Sealed>) -> Answer {
        let new = sealed.map(|s| open(signed.private, &signed.nonce, s)).transpose().map_err(|_| "The passcode could not be read.")?;
        let new = new.as_deref().map(scramble).transpose()?;
        self.update(|state| {
            state.passcode = new;
            (state.wrong, state.wait_until, state.open_until) = (0, 0, 0);
            Ok(())
        })
    }

    pub fn remove_signed(&self, _by_owner: Signed) -> Answer {
        self.remove(|_| Ok(()))
    }
}

/// Proof that a command came from the managing PC.
pub struct Signed {
    nonce: String,
    private: EphemeralPrivateKey,
}

fn scramble(passcode: &str) -> Answer<Passcode> {
    let length = passcode.chars().count();
    if length < MIN_PASSCODE {
        return Err(format!("The passcode needs at least {MIN_PASSCODE} characters."));
    }
    if length > MAX_PASSCODE {
        return Err(format!("The passcode can have at most {MAX_PASSCODE} characters."));
    }
    let salt = random::<16>().map_err(|_| NO_RANDOM)?;
    let mut hash = [0; 32];
    pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, rounds(ROUNDS)?, &salt, passcode.as_bytes(), &mut hash);
    Ok(Passcode { salt: to_hex(&salt), hash: to_hex(&hash), rounds: ROUNDS })
}

fn rounds(count: u32) -> Answer<std::num::NonZeroU32> {
    count.try_into().map_err(|_| "The saved passcode is damaged.".into())
}

/// Counts wrong tries. After a few of them every further one costs a longer wait.
fn check_passcode(state: &mut State, passcode: &str) -> Answer {
    let saved = state.passcode.as_ref().ok_or("No passcode is set. Ask a Windows administrator.")?;
    let now = now_utc_secs();
    if state.wait_until > now {
        return Err(format!("Too many wrong tries. Wait {}.", in_words(state.wait_until - now)));
    }
    let damaged = "The saved passcode is damaged.";
    let salt = from_hex::<16>(&saved.salt).ok_or(damaged)?;
    let hash = from_hex::<32>(&saved.hash).ok_or(damaged)?;
    let tried = &passcode.as_bytes()[..passcode.len().min(MAX_PASSCODE * 4)];
    if pbkdf2::verify(pbkdf2::PBKDF2_HMAC_SHA256, rounds(saved.rounds)?, &salt, tried, &hash).is_ok() {
        (state.wrong, state.wait_until) = (0, 0);
        return Ok(());
    }
    state.wrong = state.wrong.saturating_add(1);
    if state.wrong < FREE_TRIES {
        return Err("Wrong passcode.".into());
    }
    let wait = 60i64.checked_shl((state.wrong - FREE_TRIES).min(16)).map_or(MAX_WAIT_SECS, |w| w.min(MAX_WAIT_SECS));
    state.wait_until = now + wait;
    Err(format!("Wrong passcode. Wait {} before the next try.", in_words(wait)))
}

fn in_words(secs: i64) -> String {
    match (secs + 59) / 60 {
        1 => "1 minute".into(),
        minutes => format!("{minutes} minutes"),
    }
}

pub use registry::RegistryStore;

mod registry {
    use super::State;
    use windows::core::{w, Error, PCWSTR};
    use windows::Win32::Foundation::{LocalFree, BOOL, ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, HLOCAL, WIN32_ERROR};
    use windows::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
    use windows::Win32::Security::{PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES};
    use windows::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteTreeW, RegGetValueW, RegOpenKeyExW, RegSetValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RRF_RT_REG_SZ,
    };

    const PARENT: &str = r"SOFTWARE\Nettle";
    const VALUE: PCWSTR = w!("State");
    /// Only Windows itself and administrators. Others must not read it either: it holds the scrambled passcode.
    const ADMINS_ONLY: &str = "D:P(A;OICI;KA;;;SY)(A;OICI;KA;;;BA)";

    pub struct RegistryStore {
        root: HKEY,
        parent: String,
        access: Option<&'static str>,
    }

    // SAFETY: `root` is one of the predefined keys, which every thread can use.
    unsafe impl Send for RegistryStore {}
    unsafe impl Sync for RegistryStore {}

    impl Default for RegistryStore {
        fn default() -> Self {
            Self { root: HKEY_LOCAL_MACHINE, parent: PARENT.into(), access: Some(ADMINS_ONLY) }
        }
    }

    struct Key(HKEY);
    impl Drop for Key {
        fn drop(&mut self) {
            // SAFETY: opened by this module and closed once.
            unsafe { let _ = RegCloseKey(self.0); }
        }
    }

    struct Access(PSECURITY_DESCRIPTOR);
    impl Access {
        fn new(text: &str) -> Result<Self, String> {
            let mut descriptor = PSECURITY_DESCRIPTOR::default();
            // SAFETY: Windows allocates the descriptor, which `drop` frees.
            unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(PCWSTR(wide(text).as_ptr()), SDDL_REVISION_1, &mut descriptor, None) }
                .map_err(|e| e.to_string())?;
            Ok(Self(descriptor))
        }
    }
    impl Drop for Access {
        fn drop(&mut self) {
            // SAFETY: allocated by Windows with LocalAlloc.
            unsafe { let _ = LocalFree(HLOCAL(self.0 .0)); }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain([0]).collect()
    }

    fn check(what: &str, code: WIN32_ERROR) -> Result<(), String> {
        if code == ERROR_SUCCESS { Ok(()) } else { Err(format!("The lock could not be {what}: {}", Error::from(code.to_hresult()).message())) }
    }

    impl RegistryStore {
        #[cfg(test)]
        pub fn for_test(parent: &str) -> Self {
            Self { root: windows::Win32::System::Registry::HKEY_CURRENT_USER, parent: parent.into(), access: None }
        }

        fn path(&self) -> Vec<u16> {
            wide(&format!(r"{}\Lock", self.parent))
        }

        fn create(&self, path: &[u16], access: Option<&Access>) -> Result<Key, String> {
            let attributes = access.map(|a| SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: a.0 .0,
                bInheritHandle: BOOL(0),
            });
            let mut key = HKEY::default();
            // SAFETY: all pointers are valid during the call.
            check("saved", unsafe {
                RegCreateKeyExW(
                    self.root, PCWSTR(path.as_ptr()), 0, PCWSTR::null(), REG_OPTION_NON_VOLATILE, KEY_READ | KEY_WRITE,
                    attributes.as_ref().map(|a| a as *const _), &mut key, None,
                )
            })?;
            Ok(Key(key))
        }
    }

    impl super::Store for RegistryStore {
        fn load(&self) -> Result<Option<State>, String> {
            let mut key = HKEY::default();
            // SAFETY: all pointers are valid during the calls. `size` is the size of the buffer in bytes.
            unsafe {
                let code = RegOpenKeyExW(self.root, PCWSTR(self.path().as_ptr()), 0, KEY_READ, &mut key);
                if code == ERROR_FILE_NOT_FOUND {
                    return Ok(None);
                }
                check("read", code)?;
                let key = Key(key);
                let mut size = 0u32;
                check("read", RegGetValueW(key.0, None, VALUE, RRF_RT_REG_SZ, None, None, Some(&mut size)))?;
                let mut text = vec![0u16; (size as usize).div_ceil(2)];
                check("read", RegGetValueW(key.0, None, VALUE, RRF_RT_REG_SZ, None, Some(text.as_mut_ptr().cast()), Some(&mut size)))?;
                let text = String::from_utf16_lossy(&text);
                serde_json::from_str(text.trim_end_matches('\0')).map(Some).map_err(|e| format!("The lock could not be read: {e}"))
            }
        }

        fn save(&self, state: Option<&State>) -> Result<(), String> {
            let path = self.path();
            let Some(state) = state else {
                // SAFETY: `path` is valid during the call.
                let code = unsafe { RegDeleteTreeW(self.root, PCWSTR(path.as_ptr())) };
                return if code == ERROR_FILE_NOT_FOUND { Ok(()) } else { check("removed", code) };
            };
            let access = self.access.map(Access::new).transpose()?;
            // The parent keeps the usual access: everyone may read it.
            self.create(&wide(&self.parent), None)?;
            let key = self.create(&path, access.as_ref())?;
            let text: Vec<u8> = wide(&serde_json::to_string(state).map_err(|e| e.to_string())?).iter().flat_map(|c| c.to_le_bytes()).collect();
            // SAFETY: the key is open and the text ends with a zero.
            check("saved", unsafe { RegSetValueExW(key.0, VALUE, 0, REG_SZ, Some(&text)) })
        }
    }
}

/// `nettle-service lock ...`, run as an administrator. Asks on the screen, because the program that
/// started it belongs to the user of this PC. `Ok(false)` means that the administrator refused.
pub fn admin_command(args: &[String]) -> Answer<bool> {
    let store = RegistryStore::default();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (question, change) = plan(&args, &store)?;
    if !ask(&question) {
        return Ok(false);
    }
    if let (Some(_), Some(dir)) = (&change, crate::api::default_token_path().parent()) {
        std::fs::create_dir_all(dir).map_err(|e| format!("Could not create {}: {e}", dir.display()))?;
        protect_folder(dir)?;
    }
    store.save(change.as_ref())?;
    Ok(true)
}

/// What to ask, and the state after a yes.
fn plan(args: &[&str], store: &dyn Store) -> Answer<(String, Option<State>)> {
    let now = now_utc_secs();
    let current = || store.load()?.ok_or_else(|| "The lock is not on.".to_string());
    Ok(match args {
        ["on"] => {
            ("Lock Nettle on this PC?\n\nBlocks, speed limits and settings can then be changed only with permission.".into(), Some(State::new(None)?))
        }
        ["on", "passcode"] => {
            let state = State { grant_until: now + GRANT_SECS, ..State::new(None)? };
            ("Lock Nettle on this PC with the passcode you chose?\n\nBlocks, speed limits and settings can then be changed only with it.".into(), Some(state))
        }
        ["on", "owner", id, name] => {
            from_hex::<32>(id).ok_or("The key of the other PC is not valid.")?;
            let name = clean_name(&hex_text(name).ok_or("The name of the other PC is not valid.")?);
            let question = format!(
                "Lock Nettle on this PC and let \u{201c}{name}\u{201d} manage it?\n\nOnly that PC can then change blocks, speed limits and settings."
            );
            (question, Some(State::new(Some(Owner { id: id.to_lowercase(), name }))?))
        }
        ["off"] => {
            current()?;
            ("Remove the lock from Nettle on this PC?\n\nEveryone who uses this PC can then change blocks and speed limits.".into(), None)
        }
        ["open"] => {
            let state = State { open_until: now + OPEN_SECS, ..current()? };
            (format!("Unlock Nettle on this PC for {} minutes?", OPEN_SECS / 60), Some(state))
        }
        ["passcode"] => {
            let state = State { grant_until: now + GRANT_SECS, wrong: 0, wait_until: 0, ..current()? };
            ("Change the Nettle passcode on this PC?".into(), Some(state))
        }
        _ => return Err("Use: nettle-service lock on | off | open | passcode".into()),
    })
}

fn hex_text(hex: &str) -> Option<String> {
    let bytes: Option<Vec<u8>> = hex.as_bytes().chunks(2).map(|pair| from_hex::<1>(std::str::from_utf8(pair).ok()?).map(|b| b[0])).collect();
    String::from_utf8(bytes?).ok()
}

/// The name comes from another PC and is shown in the question.
fn clean_name(name: &str) -> String {
    let words = name.split(|c: char| c.is_whitespace() || c.is_control()).filter(|w| !w.is_empty()).collect::<Vec<_>>().join(" ");
    let name: String = words.chars().filter(|c| !matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')).take(60).collect();
    if name.is_empty() { "another PC".into() } else { name }
}

fn message_box(text: &str, style: windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_STYLE) -> windows::Win32::UI::WindowsAndMessaging::MESSAGEBOX_RESULT {
    use windows::core::{w, PCWSTR};
    use windows::Win32::UI::WindowsAndMessaging::{MessageBoxW, MB_SETFOREGROUND, MB_TOPMOST};
    let text: Vec<u16> = text.encode_utf16().chain([0]).collect();
    // SAFETY: both texts end with a zero and outlive the call.
    unsafe { MessageBoxW(None, PCWSTR(text.as_ptr()), w!("Nettle"), style | MB_SETFOREGROUND | MB_TOPMOST) }
}

fn ask(question: &str) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::{IDYES, MB_DEFBUTTON2, MB_ICONQUESTION, MB_YESNO};
    message_box(question, MB_YESNO | MB_ICONQUESTION | MB_DEFBUTTON2) == IDYES
}

pub fn show_error(text: &str) {
    message_box(text, windows::Win32::UI::WindowsAndMessaging::MB_ICONERROR);
}

/// Windows lets every user add files to a new folder in ProgramData. A file put next to the database
/// while the service is off could change what it reads, so with the lock on nobody else may write there.
pub fn protect_folder(dir: &Path) -> Answer {
    use std::os::windows::fs::MetadataExt;
    const REPARSE_POINT: u32 = 0x400;
    const SYSTEM: &str = "*S-1-5-18:(OI)(CI)F";
    const ADMINS: &str = "*S-1-5-32-544:(OI)(CI)F";
    const USERS: &str = "*S-1-5-32-545:(OI)(CI)RX";
    let info = std::fs::symlink_metadata(dir).map_err(|e| format!("Could not check {}: {e}", dir.display()))?;
    if !info.is_dir() || info.file_attributes() & REPARSE_POINT != 0 {
        return Err(format!("{} is not a normal folder.", dir.display()));
    }
    let icacls = |path: &Path, args: &[&str]| {
        let output = std::process::Command::new("icacls").arg(path).args(args).output().map_err(|e| format!("icacls did not start: {e}"))?;
        if output.status.success() { Ok(()) } else { Err(format!("The access to {} could not be changed.", path.display())) }
    };
    icacls(dir, &["/setowner", "*S-1-5-32-544"])?;
    icacls(dir, &["/inheritance:r", "/grant:r", SYSTEM, ADMINS, USERS])?;
    // A file made earlier by a user still belongs to them.
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())?.flatten() {
        let is_plain = entry.metadata().is_ok_and(|m| m.is_file() && m.file_attributes() & REPARSE_POINT == 0);
        if is_plain {
            icacls(&entry.path(), &["/setowner", "*S-1-5-32-544"])?;
            icacls(&entry.path(), &["/reset"])?;
        }
    }
    let token = dir.join("api.token");
    if token.exists() {
        crate::service_scm::grant_interactive_read_acl(&token)?;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use nettle_lock::{command_message, seal};
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::sync::Arc;

    #[derive(Clone, Default)]
    pub struct Memory(pub Arc<Mutex<Option<State>>>);
    impl Store for Memory {
        fn load(&self) -> Result<Option<State>, String> {
            Ok(hold(&self.0).clone())
        }
        fn save(&self, state: Option<&State>) -> Result<(), String> {
            *hold(&self.0) = state.cloned();
            Ok(())
        }
    }

    struct Unreadable;
    impl Store for Unreadable {
        fn load(&self) -> Result<Option<State>, String> {
            Err("no access".into())
        }
        fn save(&self, _: Option<&State>) -> Result<(), String> {
            panic!("must not replace a lock that cannot be read")
        }
    }

    /// The PC that manages this one.
    pub struct Manager(Ed25519KeyPair);
    impl Manager {
        pub fn new(seed: u8) -> Self {
            Self(Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap())
        }
        pub fn id(&self) -> String {
            to_hex(self.0.public_key().as_ref())
        }
        pub fn sign(&self, challenge: &Challenge, command: &str) -> String {
            to_hex(self.0.sign(&command_message(&challenge.service, &challenge.nonce, command).unwrap()).as_ref())
        }
    }

    /// Runs `nettle-service lock ...` as if an administrator had said yes.
    pub fn as_admin(store: &Memory, args: &[&str]) {
        let (_, state) = plan(args, store).unwrap();
        store.save(state.as_ref()).unwrap();
    }

    pub fn locked(args: &[&str]) -> (Lock, Memory) {
        let store = Memory::default();
        as_admin(&store, args);
        (Lock::new(Some(Box::new(store.clone()))), store)
    }

    pub fn managed_by(manager: &Manager) -> (Lock, Memory) {
        locked(&["on", "owner", &manager.id(), &to_hex("Main PC".as_bytes())])
    }

    fn with_passcode() -> (Lock, Memory) {
        let (lock, store) = locked(&["on", "passcode"]);
        lock.choose_passcode(Some("secret1"), None).unwrap();
        (lock, store)
    }

    fn later(store: &Memory, secs: i64) {
        let mut state = hold(&store.0);
        let state = state.as_mut().unwrap();
        for time in [&mut state.open_until, &mut state.grant_until, &mut state.wait_until] {
            *time -= secs;
        }
    }

    #[test]
    fn is_off_until_an_administrator_turns_it_on() {
        let store = Memory::default();
        let lock = Lock::new(Some(Box::new(store.clone())));
        assert_eq!(lock.status().unwrap(), Status { available: true, ..Default::default() });
        assert!(!lock.is_closed());
        // Nothing the app can ask for turns it on, or prepares a passcode for later.
        assert!(lock.choose_passcode(Some("secret1"), None).is_err());
        assert!(lock.open_with_passcode("").is_err() && lock.close().is_err() && lock.remove_with_passcode("").is_err());
        assert!(lock.challenge().is_err() && hold(&store.0).is_none());

        as_admin(&store, &["on"]);
        assert!(lock.is_closed() && lock.status().unwrap().locked);
        as_admin(&store, &["open"]);
        assert!(!lock.is_closed());
        later(&store, OPEN_SECS + 1);
        assert!(lock.is_closed());
        as_admin(&store, &["off"]);
        assert!(!lock.is_closed() && plan(&["off"], &store).is_err());
        assert!(!Lock::new(None).status().unwrap().available);
    }

    #[test]
    fn counts_as_locked_if_it_cannot_be_read() {
        let lock = Lock::new(Some(Box::new(Unreadable)));
        assert!(lock.is_closed());
        assert!(lock.close().is_err() && lock.remove_with_passcode("x").is_err() && lock.status().is_err());
    }

    #[test]
    fn a_passcode_opens_it_for_ten_minutes() {
        let (lock, store) = with_passcode();
        assert!(lock.is_closed() && lock.status().unwrap().has_passcode);
        assert!(!format!("{:?}", store.0).contains("secret1"));
        assert_eq!(lock.open_with_passcode("secret2").unwrap_err(), "Wrong passcode.");
        assert!(lock.is_closed());
        lock.open_with_passcode("secret1").unwrap();
        assert!(!lock.is_closed() && lock.status().unwrap().open_until.is_some());
        lock.close().unwrap();
        assert!(lock.is_closed());
        lock.open_with_passcode("secret1").unwrap();
        later(&store, OPEN_SECS + 1);
        assert!(lock.is_closed());
    }

    #[test]
    fn being_open_is_not_enough_to_change_the_passcode_or_remove_the_lock() {
        let (lock, store) = with_passcode();
        lock.open_with_passcode("secret1").unwrap();
        assert!(lock.choose_passcode(Some("mine123"), None).is_err());
        assert!(lock.choose_passcode(None, None).is_err());
        assert!(lock.choose_passcode(Some("mine123"), Some("wrong12")).is_err());
        assert!(lock.remove_with_passcode("wrong12").is_err());
        assert!(lock.status().unwrap().locked);
        lock.choose_passcode(Some("mine123"), Some("secret1")).unwrap();
        lock.remove_with_passcode("mine123").unwrap();
        assert!(!lock.is_closed() && hold(&store.0).is_none());
    }

    #[test]
    fn an_administrator_allows_one_new_passcode_for_a_short_time() {
        let (lock, store) = with_passcode();
        as_admin(&store, &["passcode"]);
        assert!(lock.choose_passcode(Some("12345"), None).unwrap_err().contains("at least 6"));
        lock.choose_passcode(Some("second2"), None).unwrap();
        assert!(lock.choose_passcode(Some("third33"), None).is_err());
        as_admin(&store, &["passcode"]);
        later(&store, GRANT_SECS + 1);
        assert!(lock.choose_passcode(Some("third33"), None).is_err());
        lock.open_with_passcode("second2").unwrap();
    }

    #[test]
    fn guessing_takes_longer_and_longer_also_after_a_restart() {
        let (lock, store) = with_passcode();
        for _ in 0..FREE_TRIES - 1 {
            assert_eq!(lock.open_with_passcode("wrong12").unwrap_err(), "Wrong passcode.");
        }
        assert!(lock.open_with_passcode("wrong12").unwrap_err().contains("Wait 1 minute"));
        let lock = Lock::new(Some(Box::new(store.clone())));
        // Not even the right one is checked now, on any way that takes a passcode.
        for refused in [lock.open_with_passcode("secret1"), lock.remove_with_passcode("secret1"), lock.choose_passcode(None, Some("secret1"))] {
            assert!(refused.unwrap_err().contains("Too many"));
        }
        assert!(lock.status().unwrap().wait_until.is_some());
        later(&store, 61);
        assert!(lock.open_with_passcode("wrong12").unwrap_err().contains("Wait 2 minutes"));
        for _ in 0..20 {
            later(&store, MAX_WAIT_SECS + 1);
            let _ = lock.open_with_passcode("wrong12");
        }
        assert!(hold(&store.0).as_ref().unwrap().wait_until - now_utc_secs() <= MAX_WAIT_SECS);
        later(&store, MAX_WAIT_SECS + 1);
        lock.open_with_passcode("secret1").unwrap();
        assert_eq!(hold(&store.0).as_ref().unwrap().wrong, 0);
    }

    #[test]
    fn takes_each_signed_command_once_and_only_from_the_managing_pc() {
        let (main, child) = (Manager::new(1), Manager::new(2));
        let (lock, store) = managed_by(&main);
        assert_eq!(lock.status().unwrap().owner.unwrap(), Owner { id: main.id(), name: "Main PC".into() });

        let challenge = lock.challenge().unwrap();
        challenge.verify().unwrap();
        let forged = lock.check_signed("off", &challenge.nonce, &child.sign(&challenge, "off"));
        assert!(forged.err().unwrap().contains("Only Main PC"));
        // The wrong signature used it up.
        assert!(lock.check_signed("off", &challenge.nonce, &main.sign(&challenge, "off")).is_err());

        let challenge = lock.challenge().unwrap();
        let signature = main.sign(&challenge, "block");
        assert!(lock.check_signed("unblock", &challenge.nonce, &signature).is_err());
        let challenge = lock.challenge().unwrap();
        let signature = main.sign(&challenge, "block");
        assert!(lock.check_signed("block", &challenge.nonce, &signature).is_ok());
        assert!(lock.check_signed("block", &challenge.nonce, &signature).is_err());

        let challenge = lock.challenge().unwrap();
        hold(&lock.challenges).iter_mut().for_each(|w| w.made = Instant::now().checked_sub(CHALLENGE_TIME).unwrap());
        assert!(lock.check_signed("block", &challenge.nonce, &main.sign(&challenge, "block")).is_err());

        // Another PC took over: the old one has nothing to say any more.
        let challenge = lock.challenge().unwrap();
        as_admin(&store, &["on", "owner", &child.id(), &to_hex(b"Other")]);
        assert!(lock.check_signed("block", &challenge.nonce, &main.sign(&challenge, "block")).is_err());
    }

    #[test]
    fn the_managing_pc_sets_the_passcode_and_removes_the_lock() {
        let main = Manager::new(1);
        let (lock, _) = managed_by(&main);
        assert!(lock.open_with_passcode("").is_err());
        let signed = |lock: &Lock, passcode: &str| {
            let challenge = lock.challenge().unwrap();
            let sealed = seal(&challenge, passcode).unwrap();
            (lock.check_signed("x", &challenge.nonce, &main.sign(&challenge, "x")).unwrap(), sealed)
        };
        let (proof, sealed) = signed(&lock, "short");
        assert!(lock.choose_passcode_signed(proof, Some(&sealed)).unwrap_err().contains("at least"));
        let (proof, sealed) = signed(&lock, "secret1");
        lock.choose_passcode_signed(proof, Some(&sealed)).unwrap();
        lock.open_with_passcode("secret1").unwrap();
        // A passcode that was encrypted for another command cannot be used again.
        let (proof, _) = signed(&lock, "another");
        assert!(lock.choose_passcode_signed(proof, Some(&sealed)).is_err());
        let (proof, _) = signed(&lock, "another");
        lock.choose_passcode_signed(proof, None).unwrap();
        assert!(!lock.status().unwrap().has_passcode && lock.is_closed());
        lock.remove_signed(signed(&lock, "another").0).unwrap();
        assert!(!lock.is_closed());
    }

    #[test]
    fn an_administrator_sees_what_the_question_is_about() {
        let store = Memory::default();
        let id = Manager::new(1).id();
        let name = |text: &str| to_hex(text.as_bytes());
        let (question, _) = plan(&["on", "owner", &id, &name("Main\nPC \u{202e}x")], &store).unwrap();
        assert!(question.contains("\u{201c}Main PC x\u{201d}"), "{question}");
        for bad in [&["on", "owner", "abc", "00"][..], &["on", "owner", &id, "zz"], &["on", "owner", &id], &["on", "x"], &["passcode"], &["open"], &[]] {
            assert!(plan(bad, &store).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_registry_keeps_it() {
        let parent = format!(r"Software\Nettle test {}", std::process::id());
        let store = RegistryStore::for_test(&parent);
        assert_eq!(store.load().unwrap(), None);
        store.save(None).unwrap();
        let state = State::new(Some(Owner { id: "a".into(), name: "Büro PC".into() })).unwrap();
        store.save(Some(&state)).unwrap();
        let changed = State { wrong: 3, passcode: Some(scramble("secret1").unwrap()), ..state };
        store.save(Some(&changed)).unwrap();
        assert_eq!(store.load().unwrap(), Some(changed));
        store.save(None).unwrap();
        assert_eq!(store.load().unwrap(), None);
        let parent = windows::core::HSTRING::from(parent);
        // SAFETY: the name outlives the call. Only the key of this test is removed.
        unsafe { windows::Win32::System::Registry::RegDeleteTreeW(windows::Win32::System::Registry::HKEY_CURRENT_USER, &parent) }.ok().unwrap();
    }
}
