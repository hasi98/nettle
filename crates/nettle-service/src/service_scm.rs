// SPDX-License-Identifier: GPL-3.0-or-later

//! Windows Service Control Manager (SCM) integration for Nettle.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use nettle_core::capture::is_elevated;
use tracing_appender::rolling::{RollingFileAppender, Rotation};
use windows_service::service::{
    ServiceAccess, ServiceAction, ServiceActionType, ServiceControl, ServiceControlAccept,
    ServiceErrorControl, ServiceExitCode, ServiceFailureActions, ServiceFailureResetPeriod,
    ServiceInfo, ServiceStartType, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
use windows_service::{define_windows_service, service_dispatcher};

use crate::runner::run_with_ready;

pub const SERVICE_NAME: &str = "Nettle";
pub const SERVICE_DISPLAY_NAME: &str = "Nettle Network Monitor";
pub const SERVICE_DESCRIPTION: &str =
    "Continuously records per-app and per-connection network usage on Windows.";

define_windows_service!(ffi_service_main, service_main);

pub fn dispatch_service() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

fn init_service_logging() -> Result<tracing_appender::non_blocking::WorkerGuard, String> {
    let program_data = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
    let log_dir = program_data.join("Nettle").join("logs");
    std::fs::create_dir_all(&log_dir)
        .map_err(|e| format!("Failed to create log dir {}: {e}", log_dir.display()))?;

    let appender = RollingFileAppender::builder()
        .rotation(Rotation::DAILY)
        .filename_prefix("nettle")
        .filename_suffix("log")
        .max_log_files(7)
        .build(&log_dir)
        .map_err(|e| format!("Failed to initialize rolling log appender: {e}"))?;

    let (non_blocking, guard) = tracing_appender::non_blocking(appender);
    tracing_subscriber::fmt()
        .with_ansi(false)
        .with_writer(non_blocking)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    Ok(guard)
}

/// Pure control-handler decision logic, unit-testable without SCM.
pub fn handle_service_control(
    control: ServiceControl,
    shutdown: &AtomicBool,
) -> ServiceControlHandlerResult {
    match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            shutdown.store(true, Ordering::SeqCst);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    }
}

fn service_main(_arguments: Vec<OsString>) {
    let _log_guard = match init_service_logging() {
        Ok(g) => Some(g),
        Err(err) => {
            eprintln!("{err}");
            None
        }
    };

    if let Err(err) = run_service_inner() {
        tracing::error!(error = %err, "Nettle service exited with error");
    }
}

fn run_service_inner() -> Result<(), String> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_handler = Arc::clone(&shutdown);

    let status_handle =
        service_control_handler::register(SERVICE_NAME, move |control_event| {
            handle_service_control(control_event, &shutdown_handler)
        })
        .map_err(|e| format!("Failed to register service control handler: {e}"))?;

    let set_status = |state: ServiceState, wait_hint: Duration, exit_code: u32| {
        let _ = status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: if state == ServiceState::Running {
                ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
            } else {
                ServiceControlAccept::empty()
            },
            exit_code: ServiceExitCode::Win32(exit_code),
            checkpoint: 0,
            wait_hint,
            process_id: None,
        });
    };

    set_status(ServiceState::StartPending, Duration::from_secs(10), 0);
    let result = run_with_ready(shutdown, None, || {
        set_status(ServiceState::Running, Duration::default(), 0);
    });

    set_status(ServiceState::StopPending, Duration::from_secs(15), 0);
    let exit_code = if result.is_ok() { 0 } else { 1 };
    set_status(ServiceState::Stopped, Duration::default(), exit_code);

    result
}

fn require_admin(action: &str) -> Result<(), String> {
    match is_elevated() {
        Ok(true) => Ok(()),
        Ok(false) => Err(format!(
            "Error: 'nettle-service {action}' requires Administrator privileges.\n\
             Please re-run from an elevated (Administrator) terminal."
        )),
        Err(err) => Err(format!("Failed to check Administrator privileges: {err}")),
    }
}

pub fn grant_interactive_read_acl(path: &Path) -> Result<(), String> {
    // *S-1-5-4 is the language-independent SID for the Interactive Users group.
    let output = Command::new("icacls")
        .arg(path)
        .arg("/grant")
        .arg("*S-1-5-4:(R)")
        .output()
        .map_err(|e| format!("Failed to invoke icacls on {}: {e}", path.display()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        return Err(format!(
            "icacls failed for {} (status {}): {} {}",
            path.display(),
            output.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(())
}

pub fn install_service() -> Result<(), String> {
    require_admin("install")?;

    let exe_path = std::env::current_exe()
        .map_err(|e| format!("Failed to resolve current executable path: {e}"))?;

    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(|e| format!("Failed to connect to Service Control Manager: {e}"))?;

    let service_info = ServiceInfo {
        name: OsString::from(SERVICE_NAME),
        display_name: OsString::from(SERVICE_DISPLAY_NAME),
        service_type: ServiceType::OWN_PROCESS,
        start_type: ServiceStartType::AutoStart,
        error_control: ServiceErrorControl::Normal,
        executable_path: exe_path,
        launch_arguments: vec![],
        dependencies: vec![],
        account_name: None, // LocalSystem
        account_password: None,
    };

    let service = match manager.open_service(
        SERVICE_NAME,
        ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
    ) {
        Ok(existing) => {
            existing
                .change_config(&service_info)
                .map_err(|e| format!("Failed to update service '{SERVICE_NAME}': {e}"))?;
            existing
        }
        Err(_) => manager
            .create_service(
                &service_info,
                ServiceAccess::CHANGE_CONFIG | ServiceAccess::START,
            )
            .map_err(|e| format!("Failed to create service '{SERVICE_NAME}': {e}"))?,
    };

    let _ = service.set_description(SERVICE_DESCRIPTION);

    service
        .set_delayed_auto_start(true)
        .map_err(|e| format!("Failed to set delayed auto-start: {e}"))?;

    let failure_actions = ServiceFailureActions {
        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
        reboot_msg: None,
        command: None,
        actions: Some(vec![
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(5),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(10),
            },
            ServiceAction {
                action_type: ServiceActionType::Restart,
                delay: Duration::from_secs(30),
            },
        ]),
    };
    service
        .update_failure_actions(failure_actions)
        .map_err(|e| format!("Failed to configure service recovery actions: {e}"))?;
    service
        .set_failure_actions_on_non_crash_failures(true)
        .map_err(|e| format!("Failed to enable failure actions on non-crash failures: {e}"))?;

    // Ensure %ProgramData%\Nettle exists and api.token (if present) is readable by Interactive Users.
    let program_data = std::env::var_os("ProgramData")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\ProgramData"));
    let data_dir = program_data.join("Nettle");
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| format!("Failed to create {}: {e}", data_dir.display()))?;
    let token_path = data_dir.join("api.token");
    if token_path.exists() {
        grant_interactive_read_acl(&token_path)?;
    }

    println!("Installed Windows service '{SERVICE_NAME}' (Automatic Delayed, LocalSystem, restart-on-failure).");
    Ok(())
}

pub fn uninstall_service() -> Result<(), String> {
    require_admin("uninstall")?;

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("Failed to connect to Service Control Manager: {e}"))?;

    let service = manager
        .open_service(
            SERVICE_NAME,
            ServiceAccess::STOP | ServiceAccess::QUERY_STATUS | ServiceAccess::DELETE,
        )
        .map_err(|e| format!("Failed to open service '{SERVICE_NAME}': {e}"))?;

    if let Ok(status) = service.query_status() {
        if status.current_state != ServiceState::Stopped {
            let _ = service.stop();
            for _ in 0..30 {
                std::thread::sleep(Duration::from_millis(500));
                if let Ok(s) = service.query_status() {
                    if s.current_state == ServiceState::Stopped {
                        break;
                    }
                }
            }
        }
    }

    service
        .delete()
        .map_err(|e| format!("Failed to delete service '{SERVICE_NAME}': {e}"))?;

    println!("Uninstalled Windows service '{SERVICE_NAME}'.");

    use nettle_core::firewall::{FirewallBackend, WindowsFirewallBackend, AUTO_RULE_PREFIX};
    let firewall = WindowsFirewallBackend::new();
    // Blocks may stay if the user wants them. An opening for a removed program may not.
    if let Ok(firewall) = &firewall {
        let _ = firewall.set_remote_access(None);
        // Nothing is left that would end the blocks of automatic rules.
        for rule in firewall.list_nettle_rules().unwrap_or_default() {
            if rule.name.starts_with(AUTO_RULE_PREFIX) {
                let _ = firewall.remove(&rule.name);
            }
        }
    }

    print!("Remove all Nettle Windows Firewall rules in group 'Nettle'? [y/N]: ");
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let mut answer = String::new();
    if std::io::stdin().read_line(&mut answer).is_ok()
        && matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    {
        match firewall.and_then(|b| b.panic_remove_all()) {
            Ok(n) => println!("Removed {n} Nettle firewall rule(s)."),
            Err(e) => eprintln!("Warning: failed to remove Nettle firewall rules: {e}"),
        }
    }

    Ok(())
}

pub fn start_service_cmd() -> Result<(), String> {
    require_admin("start")?;

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("Failed to connect to Service Control Manager: {e}"))?;

    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::START)
        .map_err(|e| format!("Failed to open service '{SERVICE_NAME}': {e}"))?;

    service
        .start(&[] as &[&str])
        .map_err(|e| format!("Failed to start service '{SERVICE_NAME}': {e}"))?;

    println!("Started Windows service '{SERVICE_NAME}'.");
    Ok(())
}

pub fn stop_service_cmd() -> Result<(), String> {
    require_admin("stop")?;

    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(|e| format!("Failed to connect to Service Control Manager: {e}"))?;

    let service = manager
        .open_service(SERVICE_NAME, ServiceAccess::STOP)
        .map_err(|e| format!("Failed to open service '{SERVICE_NAME}': {e}"))?;

    service
        .stop()
        .map_err(|e| format!("Failed to stop service '{SERVICE_NAME}': {e}"))?;

    println!("Stopped Windows service '{SERVICE_NAME}'.");
    Ok(())
}

fn installed_service(access: ServiceAccess) -> windows_service::Result<windows_service::service::Service> {
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?.open_service(SERVICE_NAME, access)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Installed {
    No,
    Stopped,
    /// Or not known.
    Running,
}

pub fn installed_state() -> Installed {
    const ERROR_SERVICE_DOES_NOT_EXIST: i32 = 1060;
    match installed_service(ServiceAccess::QUERY_STATUS).and_then(|service| service.query_status()) {
        Ok(status) if status.current_state == ServiceState::Stopped => Installed::Stopped,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST) => Installed::No,
        _ => Installed::Running,
    }
}

pub fn start_installed_service() -> Result<(), String> {
    installed_service(ServiceAccess::START)
        .and_then(|service| service.start(&[] as &[&str]))
        .map_err(|e| format!("The installed Nettle service could not be started: {e}"))
}

/// Needs no administrator permission.
pub fn is_installed_service_running() -> bool {
    installed_service(ServiceAccess::QUERY_STATUS)
        .and_then(|service| service.query_status())
        .is_ok_and(|status| status.current_state != ServiceState::Stopped)
}

/// Returns once the service has stopped, so its port and database are free.
pub fn stop_installed_service() -> Result<(), String> {
    let fail = |e| format!("The installed Nettle service could not be stopped: {e}");
    let service = installed_service(ServiceAccess::STOP | ServiceAccess::QUERY_STATUS).map_err(fail)?;
    service.stop().map_err(fail)?;
    for _ in 0..100 {
        if service.query_status().map_err(fail)?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    Err("The installed Nettle service did not stop in time. Try again.".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn control_handler_stops_on_stop_and_shutdown() {
        let shutdown = AtomicBool::new(false);
        assert!(matches!(
            handle_service_control(ServiceControl::Interrogate, &shutdown),
            ServiceControlHandlerResult::NoError
        ));
        assert!(!shutdown.load(Ordering::SeqCst));

        assert!(matches!(
            handle_service_control(ServiceControl::Stop, &shutdown),
            ServiceControlHandlerResult::NoError
        ));
        assert!(shutdown.load(Ordering::SeqCst));

        let shutdown2 = AtomicBool::new(false);
        assert!(matches!(
            handle_service_control(ServiceControl::Shutdown, &shutdown2),
            ServiceControlHandlerResult::NoError
        ));
        assert!(shutdown2.load(Ordering::SeqCst));
    }

    #[test]
    fn control_handler_returns_not_implemented_for_unhandled_controls() {
        let shutdown = AtomicBool::new(false);
        assert!(matches!(
            handle_service_control(ServiceControl::Pause, &shutdown),
            ServiceControlHandlerResult::NotImplemented
        ));
        assert!(!shutdown.load(Ordering::SeqCst));
    }
}
