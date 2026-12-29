// SPDX-License-Identifier: GPL-3.0-or-later
//! `nettle-service panic`: removes the firewall rules at once, also when nothing else of Nettle works,
//! and leaves a request for the service to forget all blocks and limits, or they would come back.
//!
//! The request is a registry value that only administrators can write. Other users can create files
//! in the data folder, so a file there would be a way around the lock.
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nettle_core::firewall::{FirewallBackend, FirewallManager, WindowsFirewallBackend};
use nettle_core::storage::Database;
use windows::core::{w, Error, PCWSTR};
use windows::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_SUCCESS, WIN32_ERROR};
use windows::Win32::System::Registry::{
    RegDeleteKeyValueW, RegGetValueW, RegSetKeyValueW, HKEY, HKEY_LOCAL_MACHINE, REG_SZ,
    RRF_RT_REG_SZ,
};

use crate::api::ApiState;
use crate::runner::now_utc_secs;
use crate::service_scm::{
    installed_state, start_installed_service, stop_installed_service, Installed,
};
use crate::speed_limits::save_file;

/// The service looks every 5 seconds, but may be busy with its database.
const PATIENCE: Duration = Duration::from_secs(20);
const VALUE: PCWSTR = w!("ClearAll");

pub trait Requests {
    /// The id of the request that waits.
    fn read(&self) -> Result<Option<String>, String>;
    fn write(&self, id: &str) -> Result<(), String>;
    fn remove(&self) -> Result<(), String>;
}

pub struct RegistryRequests {
    root: HKEY,
    key: PCWSTR,
}

impl Default for RegistryRequests {
    fn default() -> Self {
        Self {
            root: HKEY_LOCAL_MACHINE,
            key: w!(r"SOFTWARE\Nettle"),
        }
    }
}

fn check(code: WIN32_ERROR) -> Result<(), String> {
    if code == ERROR_SUCCESS {
        Ok(())
    } else {
        Err(Error::from(code.to_hresult()).message())
    }
}

impl Requests for RegistryRequests {
    fn read(&self) -> Result<Option<String>, String> {
        let mut text = [0u16; 64];
        let mut size = size_of_val(&text) as u32;
        // SAFETY: `size` is the size of the buffer in bytes.
        let code = unsafe {
            RegGetValueW(
                self.root,
                self.key,
                VALUE,
                RRF_RT_REG_SZ,
                None,
                Some(text.as_mut_ptr().cast()),
                Some(&mut size),
            )
        };
        if code == ERROR_FILE_NOT_FOUND {
            return Ok(None);
        }
        check(code)?;
        Ok(Some(
            String::from_utf16_lossy(&text)
                .trim_end_matches('\0')
                .to_string(),
        ))
    }
    fn write(&self, id: &str) -> Result<(), String> {
        let text: Vec<u16> = id.encode_utf16().chain([0]).collect();
        // SAFETY: the text ends with a zero and outlives the call.
        check(unsafe {
            RegSetKeyValueW(
                self.root,
                self.key,
                VALUE,
                REG_SZ.0,
                Some(text.as_ptr().cast()),
                size_of_val(&text[..]) as u32,
            )
        })
    }
    fn remove(&self) -> Result<(), String> {
        // SAFETY: the names are constants.
        let code = unsafe { RegDeleteKeyValueW(self.root, self.key, VALUE) };
        if code == ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            check(code)
        }
    }
}

/// In this order: an active automatic rule would make its blocks again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    AutoRules,
    Protection,
    Sites,
    Firewall,
    ComputerLimit,
    SpeedLimits,
}
const STEPS: [Step; 6] = [
    Step::AutoRules,
    Step::Protection,
    Step::Sites,
    Step::Firewall,
    Step::ComputerLimit,
    Step::SpeedLimits,
];

/// The side of the service.
pub struct Emergency {
    requests: Box<dyn Requests>,
    /// Remembers a request that was done but cannot be removed, or it would clear new rules at each
    /// start. Where this cannot be saved, new rules cannot be saved either.
    done_file: PathBuf,
    done: Option<String>,
    /// What is still to do for a request. Steps that worked are not repeated.
    left: Option<(String, Vec<Step>)>,
}

impl Emergency {
    pub fn new(requests: Box<dyn Requests>, done_file: PathBuf) -> Self {
        let done = std::fs::read_to_string(&done_file).ok();
        Self {
            requests,
            done_file,
            done,
            left: None,
        }
    }

    /// Does what a waiting request asks for. What fails is tried again the next time.
    pub fn poll(&mut self, mut clear: impl FnMut(Step) -> Result<(), String>) {
        let Ok(Some(id)) = self.requests.read() else {
            return;
        };
        if self.done.as_ref() == Some(&id) {
            return;
        }
        let (mut left, first) = match self.left.take() {
            Some((old, left)) if old == id => (left, false),
            _ => (STEPS.to_vec(), true),
        };
        let before = left.len();
        let mut errors = Vec::new();
        left.retain(|step| match clear(*step) {
            Ok(()) => false,
            Err(error) => {
                errors.push(format!("{step:?}: {error}"));
                true
            }
        });
        if !left.is_empty() {
            if first || left.len() < before {
                tracing::error!(?errors, "Not everything could be cleared. Trying again.");
            }
            self.left = Some((id, left));
            return;
        }
        tracing::warn!("Cleared all rules and limits, as an administrator asked");
        if let Err(error) = self.requests.remove() {
            tracing::error!(error, "Could not remove the request to clear all rules");
            if let Err(error) = save_file(&self.done_file, id.as_bytes()) {
                tracing::error!(error, "Could not remember the request to clear all rules");
            }
        }
        self.done = Some(id);
    }
}

/// Before the service applies anything it saved. Works on the files, also on damaged ones.
pub fn clear_saved(
    step: Step,
    db_path: &Path,
    fw: &FirewallManager,
    db: &mut Database,
) -> Result<(), String> {
    let remove = |name| match std::fs::remove_file(db_path.with_file_name(name)) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    };
    match step {
        Step::AutoRules => {
            crate::modes::clear_saved(&db_path.with_file_name("modes.json"))
                .and(crate::priorities::clear_saved(&db_path.with_file_name("priorities.json")))
                .and(crate::auto_rules::turn_saved_off(&db_path.with_file_name("auto-rules.json")))
        }
        Step::Protection => {
            crate::protection::turn_saved_off(db_path.parent().unwrap_or(Path::new(".")))
        }
        Step::Sites => crate::sites::turn_saved_off(db_path.parent().unwrap_or(Path::new("."))),
        Step::Firewall => fw
            .panic_all(Some(db), now_utc_secs(), "cli")
            .map(drop)
            .map_err(|e| e.0),
        Step::ComputerLimit => remove("computer-limit.json"),
        Step::SpeedLimits => remove("speed-limits.json"),
    }
}

pub fn clear_running(step: Step, state: &ApiState) -> Result<(), String> {
    match step {
        Step::AutoRules => state.modes.clear()
            .and(state.priorities.clear())
            .and(state.auto_rules.turn_all_off("cli").map(drop)),
        Step::Protection => state.protection.turn_all_off(),
        Step::Sites => state.sites.turn_off(),
        Step::Firewall => {
            let mut db = state.write_db.lock().unwrap_or_else(|e| e.into_inner());
            state
                .fw
                .panic_all(Some(&mut db), now_utc_secs(), "cli")
                .map(drop)
                .map_err(|e| e.0)
        }
        Step::ComputerLimit => state.computer_limit.clear().map(drop),
        Step::SpeedLimits => state.speed_limits.clear(),
    }
}

/// What the command needs from Windows.
trait Pc {
    /// How many rules were removed.
    fn remove_rules(&self) -> Result<usize, String>;
    fn service(&self) -> Installed;
    fn restart_service(&self) -> Result<(), String>;
    fn wait(&self, time: Duration);
}

struct ThisPc;
impl Pc for ThisPc {
    fn remove_rules(&self) -> Result<usize, String> {
        let backend = WindowsFirewallBackend::new().map_err(|e| e.0)?;
        let removed = backend.panic_remove_all().map_err(|e| e.0)?;
        backend.set_remote_access(None).map_err(|e| e.0)?;
        Ok(removed)
    }
    fn service(&self) -> Installed {
        installed_state()
    }
    fn restart_service(&self) -> Result<(), String> {
        stop_installed_service()?;
        start_installed_service()
    }
    fn wait(&self, time: Duration) {
        std::thread::sleep(time);
    }
}

pub fn command() -> Result<(), String> {
    run(
        &ThisPc,
        &RegistryRequests::default(),
        PATIENCE,
        &mut |line| println!("{line}"),
    )
}

/// Fails only if the firewall rules are still there.
fn run(
    pc: &dyn Pc,
    requests: &dyn Requests,
    patience: Duration,
    say: &mut dyn FnMut(&str),
) -> Result<(), String> {
    let first = pc.remove_rules();
    match &first {
        Ok(count) => say(&format!("Removed {count} firewall rule(s) of Nettle.")),
        Err(error) => say(&format!(
            "The firewall rules could not be removed yet: {error}"
        )),
    }
    let service = pc.service();
    let mut cleared = false;
    if service == Installed::No {
        say("The Nettle service is not installed, so there is nothing else to turn off.");
    } else {
        let id = format!("{:016x}", rand::random::<u64>());
        match requests.write(&id) {
            Err(error) => say(&format!(
                "The service could not be told to forget its rules, so blocks may come back while it runs: {error}\n\
                 To prevent that, run: nettle-service stop"
            )),
            Ok(()) if service == Installed::Stopped => {
                say("The Nettle service is not running. When it starts, it removes all blocks and speed limits and turns automatic rules, blocked countries, blocked websites, questions about new programs and the VPN guard off, before it applies any.");
            }
            Ok(()) => {
                say("Waiting for the Nettle service...");
                let done = || requests.read().is_ok_and(|now| now.as_ref() != Some(&id));
                let wait = || {
                    let start = Instant::now();
                    while !done() && start.elapsed() < patience {
                        pc.wait(Duration::from_millis(250));
                    }
                    done()
                };
                cleared = wait();
                if !cleared {
                    say("The service does not answer. Restarting it...");
                    match pc.restart_service() {
                        Ok(()) => cleared = wait(),
                        Err(error) => say(&error),
                    }
                }
                say(if cleared {
                    "All blocks and speed limits are removed. Automatic rules are kept, but off. The same goes for blocked countries, blocked websites, questions about new programs and the VPN guard."
                } else {
                    "The service has not turned off its limits and automatic rules yet. It does so when it works again."
                });
            }
        }
    }
    // The service may have made some again before it saw the request.
    let last = if cleared && first.is_ok() {
        first
    } else {
        pc.remove_rules()
    };
    last.map(drop).map_err(|error| {
        format!(
            "Error: the firewall rules could not be removed: {error}\n\
             Try this in PowerShell as administrator: Remove-NetFirewallRule -Group \"Nettle\""
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    #[derive(Clone, Default)]
    struct FakeRequests {
        id: Rc<RefCell<Option<String>>>,
        broken: Rc<Cell<bool>>,
    }
    impl Requests for FakeRequests {
        fn read(&self) -> Result<Option<String>, String> {
            Ok(self.id.borrow().clone())
        }
        fn write(&self, id: &str) -> Result<(), String> {
            self.remove()?;
            *self.id.borrow_mut() = Some(id.into());
            Ok(())
        }
        fn remove(&self) -> Result<(), String> {
            if self.broken.get() {
                return Err("denied".into());
            }
            *self.id.borrow_mut() = None;
            Ok(())
        }
    }

    fn file() -> PathBuf {
        std::env::temp_dir().join(format!(
            "nettle-panic-{}-{}",
            std::process::id(),
            rand::random::<u32>()
        ))
    }

    #[test]
    fn only_failed_steps_are_repeated() {
        let requests = FakeRequests::default();
        let mut service = Emergency::new(Box::new(requests.clone()), file());
        service.poll(|_| panic!("nothing was asked"));
        requests.write("a").unwrap();
        let mut seen = Vec::new();
        service.poll(|step| {
            seen.push(step);
            if step == Step::ComputerLimit {
                Err("busy".into())
            } else {
                Ok(())
            }
        });
        assert_eq!(seen, STEPS);
        assert!(requests.read().unwrap().is_some());
        seen.clear();
        service.poll(|step| {
            seen.push(step);
            Ok(())
        });
        assert_eq!(
            (seen, requests.read().unwrap()),
            (vec![Step::ComputerLimit], None)
        );
    }

    #[test]
    fn a_request_that_cannot_be_removed_counts_once() {
        let (requests, file) = (FakeRequests::default(), file());
        requests.write("a").unwrap();
        requests.broken.set(true);
        let mut service = Emergency::new(Box::new(requests.clone()), file.clone());
        let mut count = 0;
        let mut poll = |service: &mut Emergency| {
            service.poll(|_| {
                count += 1;
                Ok(())
            });
            count
        };
        assert_eq!((poll(&mut service), poll(&mut service)), (6, 6));
        let mut restarted = Emergency::new(Box::new(requests.clone()), file.clone());
        assert_eq!(poll(&mut restarted), 6);
        requests.broken.set(false);
        requests.write("b").unwrap();
        assert_eq!(poll(&mut restarted), 12);
        std::fs::remove_file(file).unwrap();
    }

    #[test]
    fn the_registry_keeps_the_request() {
        use windows::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};
        let name = windows::core::HSTRING::from(format!(
            r"Software\Nettle panic test {}",
            std::process::id()
        ));
        let requests = RegistryRequests {
            root: HKEY_CURRENT_USER,
            key: PCWSTR(name.as_ptr()),
        };
        assert_eq!(requests.read(), Ok(None));
        requests.remove().unwrap();
        requests.write("0123456789abcdef").unwrap();
        assert_eq!(requests.read(), Ok(Some("0123456789abcdef".into())));
        requests.remove().unwrap();
        assert_eq!(requests.read(), Ok(None));
        // SAFETY: the name outlives the call. Only the key of this test is removed.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, &name) }
            .ok()
            .unwrap();
    }

    struct FakePc {
        requests: FakeRequests,
        service: Installed,
        /// The service answers now, or only after a restart.
        answers: Cell<bool>,
        can_restart: bool,
        firewall_works: Cell<bool>,
        rules: Cell<usize>,
        restarts: Cell<usize>,
    }
    impl FakePc {
        fn new(service: Installed) -> Self {
            Self {
                requests: FakeRequests::default(),
                service,
                answers: Cell::new(false),
                can_restart: false,
                firewall_works: Cell::new(true),
                rules: Cell::new(3),
                restarts: Cell::new(0),
            }
        }
        fn run(&self) -> (bool, String) {
            let mut text = String::new();
            let result = run(
                self,
                &self.requests,
                Duration::from_millis(5),
                &mut |line| text += line,
            );
            (result.is_ok(), text)
        }
        fn waits(&self) -> bool {
            self.requests.id.borrow().is_some()
        }
    }
    impl Pc for FakePc {
        fn remove_rules(&self) -> Result<usize, String> {
            if self.firewall_works.get() {
                Ok(self.rules.replace(0))
            } else {
                Err("firewall broken".into())
            }
        }
        fn service(&self) -> Installed {
            // A tick of the service right after the first removal.
            if self.service == Installed::Running {
                self.rules.set(2);
            }
            self.service
        }
        fn restart_service(&self) -> Result<(), String> {
            self.restarts.set(self.restarts.get() + 1);
            self.answers.set(self.can_restart);
            if self.can_restart {
                Ok(())
            } else {
                Err("cannot stop".into())
            }
        }
        fn wait(&self, time: Duration) {
            if self.answers.get() {
                self.rules.set(0);
                self.requests.remove().unwrap();
            }
            std::thread::sleep(time.min(Duration::from_millis(1)));
        }
    }

    #[test]
    fn the_command_works_whatever_state_the_service_is_in() {
        let pc = FakePc::new(Installed::No);
        assert!(pc.run().0 && !pc.waits());
        let pc = FakePc::new(Installed::Stopped);
        assert!(pc.run().0 && pc.waits() && pc.restarts.get() == 0);

        let pc = FakePc::new(Installed::Running);
        pc.answers.set(true);
        let (ok, text) = pc.run();
        assert!(
            ok && !pc.waits()
                && text.contains("Automatic rules are kept")
                && pc.restarts.get() == 0,
            "{text}"
        );

        // It hangs: a restart helps, or not. What it made again in between is gone in both cases.
        for can_restart in [true, false] {
            let pc = FakePc {
                can_restart,
                ..FakePc::new(Installed::Running)
            };
            let (ok, text) = pc.run();
            assert_eq!(
                (ok, pc.rules.get(), pc.restarts.get(), pc.waits()),
                (true, 0, 1, !can_restart),
                "{text}"
            );
        }

        // The registry or the firewall refuses.
        let pc = FakePc::new(Installed::Running);
        pc.requests.broken.set(true);
        let (ok, text) = pc.run();
        assert!(
            ok && pc.rules.get() == 0 && text.contains("nettle-service stop"),
            "{text}"
        );
        let pc = FakePc::new(Installed::Stopped);
        pc.firewall_works.set(false);
        assert!(!pc.run().0 && pc.waits());
    }
}
