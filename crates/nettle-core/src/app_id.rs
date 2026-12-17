// SPDX-License-Identifier: GPL-3.0-or-later

//! Process-to-app identification and non-blocking background SHA-256 hashing.

use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use sha2::{Digest, Sha256};
use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, ERROR_ACCESS_DENIED, FILETIME, HANDLE};
use windows::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW,
};
use windows::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppInfo {
    pub exe_path: String,
    pub name: String,
    pub start_time: Option<u64>,
    pub sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProcessProbe {
    Alive {
        exe_path: String,
        name: String,
        start_time: Option<u64>,
    },
    AccessDenied,
    ExitedOrMissing,
}

pub trait ProcessInspector: Send + Sync {
    fn probe(&self, pid: u32) -> ProcessProbe;

    fn same_process(&self, _pid: u32, _created: u64) -> bool {
        false
    }
}

#[derive(Debug, Default)]
pub struct WindowsProcessInspector;

impl ProcessInspector for WindowsProcessInspector {
    fn same_process(&self, pid: u32, created: u64) -> bool {
        if pid == 0 || pid == 4 {
            return created == 0;
        }
        let Ok(handle) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }) else {
            return false;
        };
        let current = query_process_start_time(handle);
        unsafe { let _ = CloseHandle(handle); }
        current == Some(created)
    }

    fn probe(&self, pid: u32) -> ProcessProbe {
        if pid == 0 {
            return ProcessProbe::Alive {
                exe_path: "System Idle Process".to_string(),
                name: "System Idle Process".to_string(),
                start_time: Some(0),
            };
        }
        if pid == 4 {
            return ProcessProbe::Alive {
                exe_path: "System".to_string(),
                name: "System".to_string(),
                start_time: Some(0),
            };
        }

        let handle = match unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) } {
            Ok(h) => h,
            Err(err) => {
                if err.code() == ERROR_ACCESS_DENIED.to_hresult() {
                    return ProcessProbe::AccessDenied;
                }
                return ProcessProbe::ExitedOrMissing;
            }
        };

        let start_time = query_process_start_time(handle);

        let mut buf = [0u16; 1024];
        let mut len = buf.len() as u32;
        let ok = unsafe {
            QueryFullProcessImageNameW(handle, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len)
        };
        unsafe {
            let _ = CloseHandle(handle);
        }

        if ok.is_err() || len == 0 {
            return ProcessProbe::ExitedOrMissing;
        }

        let exe_path = String::from_utf16_lossy(&buf[..len as usize]);
        let fallback_name = Path::new(&exe_path)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(&exe_path)
            .to_string();

        // svchost.exe is recorded as svchost.exe for Layer 1; per-service attribution is out of scope.
        let name = if fallback_name.eq_ignore_ascii_case("svchost.exe") {
            "svchost.exe".to_string()
        } else {
            query_file_description(&exe_path).unwrap_or(fallback_name)
        };

        ProcessProbe::Alive {
            exe_path,
            name,
            start_time,
        }
    }
}

fn query_process_start_time(handle: HANDLE) -> Option<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    unsafe {
        GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user).ok()?;
    }
    Some(((creation.dwHighDateTime as u64) << 32) | (creation.dwLowDateTime as u64))
}

fn query_file_description(exe_path: &str) -> Option<String> {
    let wide_path: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let size = unsafe { GetFileVersionInfoSizeW(PCWSTR(wide_path.as_ptr()), None) };
    if size == 0 {
        return None;
    }

    let mut buffer = vec![0u8; size as usize];
    let ok = unsafe {
        GetFileVersionInfoW(
            PCWSTR(wide_path.as_ptr()),
            0,
            size,
            buffer.as_mut_ptr() as *mut c_void,
        )
    };
    if ok.is_err() {
        return None;
    }

    let (lang, code_page) = query_translation(&buffer).unwrap_or((0x0409, 0x04B0));
    let subblock = format!("\\StringFileInfo\\{lang:04x}{code_page:04x}\\FileDescription");
    query_version_string(&buffer, &subblock).or_else(|| {
        if (lang, code_page) != (0x0409, 0x04B0) {
            query_version_string(&buffer, "\\StringFileInfo\\040904b0\\FileDescription")
        } else {
            None
        }
    })
}

fn query_translation(buffer: &[u8]) -> Option<(u16, u16)> {
    let subblock: Vec<u16> = "\\VarFileInfo\\Translation"
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr() as *const c_void,
            PCWSTR(subblock.as_ptr()),
            &mut ptr,
            &mut len,
        )
    };
    if !ok.as_bool() || ptr.is_null() || len < 4 {
        return None;
    }
    let words = unsafe { std::slice::from_raw_parts(ptr as *const u16, 2) };
    Some((words[0], words[1]))
}

fn query_version_string(buffer: &[u8], subblock: &str) -> Option<String> {
    let wide: Vec<u16> = subblock.encode_utf16().chain(std::iter::once(0)).collect();
    let mut ptr: *mut c_void = std::ptr::null_mut();
    let mut len: u32 = 0;
    let ok = unsafe {
        VerQueryValueW(
            buffer.as_ptr() as *const c_void,
            PCWSTR(wide.as_ptr()),
            &mut ptr,
            &mut len,
        )
    };
    if !ok.as_bool() || ptr.is_null() || len == 0 {
        return None;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr as *const u16, len as usize) };
    let trimmed_len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    let s = String::from_utf16_lossy(&slice[..trimmed_len])
        .trim()
        .to_string();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct HashCacheKey {
    path: PathBuf,
    size: u64,
    modified: Option<SystemTime>,
}

#[derive(Debug, Default)]
struct HashCacheState {
    by_key: HashMap<HashCacheKey, String>,
    latest_by_path: HashMap<String, String>,
    in_flight: HashSet<PathBuf>,
}

/// Non-blocking background SHA-256 hasher with `(path, size, modified_time)` cache.
#[derive(Clone)]
pub struct BackgroundHasher {
    state: Arc<Mutex<HashCacheState>>,
    tx: Sender<PathBuf>,
    hash_computations: Arc<AtomicUsize>,
}

impl BackgroundHasher {
    pub fn new() -> Self {
        let state = Arc::new(Mutex::new(HashCacheState::default()));
        let hash_computations = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel::<PathBuf>();

        let worker_state = Arc::clone(&state);
        let worker_count = Arc::clone(&hash_computations);
        std::thread::Builder::new()
            .name("nettle-sha256".to_string())
            .spawn(move || {
                while let Ok(path) = rx.recv() {
                    Self::process_path(&worker_state, &worker_count, &path);
                }
            })
            .expect("failed to spawn background hasher thread");

        Self {
            state,
            tx,
            hash_computations,
        }
    }

    pub fn enqueue(&self, path: &Path) {
        if !path.is_absolute() {
            return;
        }
        let mut guard = self.state.lock().unwrap();
        if guard.in_flight.contains(path) {
            return;
        }
        if let Ok(meta) = std::fs::metadata(path) {
            let key = HashCacheKey {
                path: path.to_path_buf(),
                size: meta.len(),
                modified: meta.modified().ok(),
            };
            if guard.by_key.contains_key(&key) {
                return;
            }
        }
        guard.in_flight.insert(path.to_path_buf());
        drop(guard);
        let _ = self.tx.send(path.to_path_buf());
    }

    pub fn get_cached(&self, exe_path: &str) -> Option<String> {
        let guard = self.state.lock().unwrap();
        guard.latest_by_path.get(exe_path).cloned()
    }

    pub fn hash_computations(&self) -> usize {
        self.hash_computations.load(Ordering::Relaxed)
    }

    fn process_path(
        state: &Arc<Mutex<HashCacheState>>,
        hash_computations: &Arc<AtomicUsize>,
        path: &Path,
    ) {
        let meta = match std::fs::metadata(path) {
            Ok(m) => m,
            Err(_) => {
                state.lock().unwrap().in_flight.remove(path);
                return;
            }
        };

        let key = HashCacheKey {
            path: path.to_path_buf(),
            size: meta.len(),
            modified: meta.modified().ok(),
        };

        {
            let guard = state.lock().unwrap();
            if guard.by_key.contains_key(&key) {
                drop(guard);
                state.lock().unwrap().in_flight.remove(path);
                return;
            }
        }

        if let Ok(digest) = compute_sha256(path) {
            hash_computations.fetch_add(1, Ordering::Relaxed);
            let mut guard = state.lock().unwrap();
            guard
                .latest_by_path
                .insert(path.to_string_lossy().to_string(), digest.clone());
            guard.by_key.insert(key, digest);
            guard.in_flight.remove(path);
        } else {
            state.lock().unwrap().in_flight.remove(path);
        }
    }
}

impl Default for BackgroundHasher {
    fn default() -> Self {
        Self::new()
    }
}

fn compute_sha256(path: &Path) -> std::io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

pub struct AppIdentifier {
    inspector: Box<dyn ProcessInspector>,
    hasher: BackgroundHasher,
    by_pid: HashMap<u32, AppInfo>,
}

impl AppIdentifier {
    pub fn new() -> Self {
        Self::with_inspector(Box::new(WindowsProcessInspector))
    }

    pub fn with_inspector(inspector: Box<dyn ProcessInspector>) -> Self {
        Self {
            inspector,
            hasher: BackgroundHasher::new(),
            by_pid: HashMap::new(),
        }
    }

    pub fn resolve(&mut self, pid: u32) -> AppInfo {
        // Validate creation time before reusing a path. A PID alone is not an identity.
        if let Some(app) = self.by_pid.get_mut(&pid) {
            if app.start_time.is_some_and(|t| self.inspector.same_process(pid, t)) {
                if app.sha256.is_none() && Path::new(&app.exe_path).is_absolute() {
                    app.sha256 = self.hasher.get_cached(&app.exe_path);
                }
                return app.clone();
            }
        }
        match self.inspector.probe(pid) {
            ProcessProbe::Alive {
                exe_path,
                name,
                start_time,
            } => {
                // Only enqueue hashing for real filesystem paths (not "System", etc.).
                let p = Path::new(&exe_path);
                if p.is_absolute() {
                    self.hasher.enqueue(p);
                }
                let sha256 = self.hasher.get_cached(&exe_path);
                let info = AppInfo {
                    exe_path,
                    name,
                    start_time,
                    sha256,
                };
                self.by_pid.insert(pid, info.clone());
                info
            }
            ProcessProbe::AccessDenied => {
                if let Some(cached) = self.by_pid.get_mut(&pid) {
                    if cached.sha256.is_none() {
                        cached.sha256 = self.hasher.get_cached(&cached.exe_path);
                    }
                    return cached.clone();
                }
                let info = AppInfo {
                    exe_path: format!("unknown:pid:{pid}"),
                    name: format!("unknown (PID {pid})"),
                    start_time: None,
                    sha256: None,
                };
                self.by_pid.insert(pid, info.clone());
                info
            }
            ProcessProbe::ExitedOrMissing => {
                if let Some(cached) = self.by_pid.get_mut(&pid) {
                    if cached.sha256.is_none() {
                        cached.sha256 = self.hasher.get_cached(&cached.exe_path);
                    }
                    return cached.clone();
                }
                AppInfo {
                    exe_path: format!("exited:pid:{pid}"),
                    name: format!("exited (PID {pid})"),
                    start_time: None,
                    sha256: None,
                }
            }
        }
    }

    pub fn cached_sha256(&self, exe_path: &str) -> Option<String> {
        self.hasher.get_cached(exe_path)
    }
}

impl Default for AppIdentifier {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;
    use std::time::Duration;

    struct MockInspector {
        responses: StdMutex<HashMap<u32, ProcessProbe>>,
    }

    impl ProcessInspector for MockInspector {
        fn probe(&self, pid: u32) -> ProcessProbe {
            self.responses
                .lock()
                .unwrap()
                .get(&pid)
                .cloned()
                .unwrap_or(ProcessProbe::ExitedOrMissing)
        }
    }

    #[test]
    fn repeated_events_reuse_only_verified_identity() {
        struct Verified;
        impl ProcessInspector for Verified {
            fn probe(&self, _: u32) -> ProcessProbe {
                panic!("verified process should skip executable metadata");
            }
            fn same_process(&self, pid: u32, created: u64) -> bool {
                pid == 12 && created == 34
            }
        }
        let mut id = AppIdentifier::with_inspector(Box::new(Verified));
        id.by_pid.insert(12, AppInfo {
            exe_path: "example.exe".into(), name: "example".into(),
            start_time: Some(34), sha256: None,
        });
        assert_eq!(id.resolve(12).name, "example");
    }

    #[test]
    fn pid_reuse_produces_two_different_apps() {
        let mut map = HashMap::new();
        map.insert(
            4242,
            ProcessProbe::Alive {
                exe_path: "C:\\Apps\\first.exe".to_string(),
                name: "First App".to_string(),
                start_time: Some(1000),
            },
        );
        let mock = Arc::new(MockInspector {
            responses: StdMutex::new(map),
        });

        struct SharedMock(Arc<MockInspector>);
        impl ProcessInspector for SharedMock {
            fn probe(&self, pid: u32) -> ProcessProbe {
                self.0.probe(pid)
            }
        }

        let mut id = AppIdentifier::with_inspector(Box::new(SharedMock(Arc::clone(&mock))));
        let first = id.resolve(4242);
        assert_eq!(first.exe_path, "C:\\Apps\\first.exe");
        assert_eq!(first.start_time, Some(1000));

        // OS reuses PID 4242 for a different executable and start_time.
        mock.responses.lock().unwrap().insert(
            4242,
            ProcessProbe::Alive {
                exe_path: "C:\\Apps\\second.exe".to_string(),
                name: "Second App".to_string(),
                start_time: Some(2000),
            },
        );
        let second = id.resolve(4242);
        assert_eq!(second.exe_path, "C:\\Apps\\second.exe");
        assert_eq!(second.start_time, Some(2000));
        assert_ne!(first.exe_path, second.exe_path);
        assert_ne!(first.start_time, second.start_time);
    }

    #[test]
    fn access_denied_returns_unknown_with_pid() {
        let mut map = HashMap::new();
        map.insert(777, ProcessProbe::AccessDenied);
        let mock = MockInspector {
            responses: StdMutex::new(map),
        };
        let mut id = AppIdentifier::with_inspector(Box::new(mock));
        let info = id.resolve(777);
        assert_eq!(info.name, "unknown (PID 777)");
        assert_eq!(info.exe_path, "unknown:pid:777");
    }

    #[test]
    fn hash_cache_hashes_unchanged_file_once() {
        let dir = std::env::temp_dir().join(format!("nettle_hash_test_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file_path = dir.join("sample.bin");
        std::fs::write(&file_path, b"nettle-test-binary-payload").unwrap();

        let hasher = BackgroundHasher::new();
        hasher.enqueue(&file_path);

        for _ in 0..50 {
            if hasher.get_cached(&file_path.to_string_lossy()).is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        let first_hash = hasher
            .get_cached(&file_path.to_string_lossy())
            .expect("expected hash to be computed");
        assert_eq!(hasher.hash_computations(), 1);

        // Enqueue the exact same unchanged file again -> must not re-hash.
        hasher.enqueue(&file_path);
        std::thread::sleep(Duration::from_millis(30));
        assert_eq!(hasher.hash_computations(), 1);
        assert_eq!(
            hasher.get_cached(&file_path.to_string_lossy()).as_deref(),
            Some(first_hash.as_str())
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
