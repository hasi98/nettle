// SPDX-License-Identifier: GPL-3.0-or-later
//! Dynamically load only the pinned official WinDivert 2.2.2-A binaries.
#![cfg(windows)]
use std::{
    ffi::{c_char, c_void, CString},
    io,
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::Arc,
};

pub fn default_directory() -> io::Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe
        .parent()
        .ok_or_else(|| io::Error::other("Missing executable directory"))?;
    let packaged = dir.join("windivert");
    #[cfg(debug_assertions)]
    if !packaged.exists() {
        return Ok(
            std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vendor/windivert")
        );
    }
    Ok(packaged)
}

#[repr(C, align(8))]
#[derive(Clone, Copy)]
pub struct Address(pub [u8; 80]);
impl Default for Address {
    fn default() -> Self {
        Self([0; 80])
    }
}

#[link(name = "kernel32")]
extern "system" {
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const c_char) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> i32;
}
#[link(name = "bcrypt")]
extern "system" {
    fn BCryptOpenAlgorithmProvider(
        handle: *mut *mut c_void,
        alg: *const u16,
        implementation: *const u16,
        flags: u32,
    ) -> i32;
    fn BCryptHash(
        alg: *mut c_void,
        secret: *const u8,
        secret_len: u32,
        input: *const u8,
        input_len: u32,
        output: *mut u8,
        output_len: u32,
    ) -> i32;
    fn BCryptCloseAlgorithmProvider(handle: *mut c_void, flags: u32) -> i32;
}
fn verify(path: &Path, expected: &str) -> io::Result<()> {
    let bytes = std::fs::read(path)?;
    let len = u32::try_from(bytes.len()).map_err(|_| io::Error::other("file too large"))?;
    let mut alg = std::ptr::null_mut();
    let name: Vec<u16> = "SHA256".encode_utf16().chain(Some(0)).collect();
    let status =
        unsafe { BCryptOpenAlgorithmProvider(&mut alg, name.as_ptr(), std::ptr::null(), 0) };
    if status < 0 {
        return Err(io::Error::other(format!("BCrypt open: {status:#x}")));
    }
    let mut hash = [0u8; 32];
    let status = unsafe {
        BCryptHash(
            alg,
            std::ptr::null(),
            0,
            bytes.as_ptr(),
            len,
            hash.as_mut_ptr(),
            32,
        )
    };
    unsafe {
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    if status < 0 {
        return Err(io::Error::other(format!("BCrypt hash: {status:#x}")));
    }
    let actual: String = hash.iter().map(|b| format!("{b:02X}")).collect();
    if actual != expected {
        return Err(io::Error::other(format!(
            "Unexpected SHA256 for {}",
            path.display()
        )));
    }
    Ok(())
}
type Open = unsafe extern "C" fn(*const c_char, i32, i16, u64) -> isize;
type Recv = unsafe extern "C" fn(isize, *mut u8, u32, *mut u32, *mut Address) -> i32;
type SendFn = unsafe extern "C" fn(isize, *const u8, u32, *mut u32, *const Address) -> i32;
type RecvEx =
    unsafe extern "C" fn(isize, *mut u8, u32, *mut u32, u64, *mut Address, *mut u32, *mut c_void) -> i32;
type SendEx =
    unsafe extern "C" fn(isize, *const u8, u32, *mut u32, u64, *const Address, u32, *mut c_void) -> i32;
type Shutdown = unsafe extern "C" fn(isize, i32) -> i32;
type Close = unsafe extern "C" fn(isize) -> i32;
type SetParam = unsafe extern "C" fn(isize, i32, u64) -> i32;
pub struct Divert {
    module: *mut c_void,
    open: Open,
    recv: Recv,
    send: SendFn,
    recv_ex: RecvEx,
    send_ex: SendEx,
    shutdown: Shutdown,
    close: Close,
    set_param: SetParam,
    _dll_lock: std::fs::File,
    _driver_lock: std::fs::File,
}
// DLL function pointers are immutable and WinDivert supports multi-threaded handles.
unsafe impl Send for Divert {}
unsafe impl Sync for Divert {}
impl Divert {
    pub fn load(path: &Path) -> io::Result<Arc<Self>> {
        if !path.is_absolute() {
            return Err(io::Error::other("WinDivert DLL path must be absolute"));
        }
        let path = path.canonicalize()?;
        use std::os::windows::fs::OpenOptionsExt;
        let lock = |p: &Path| std::fs::OpenOptions::new().read(true).share_mode(1).open(p);
        let dll_lock = lock(&path)?;
        let driver_lock = lock(&path.with_file_name("WinDivert64.sys"))?;
        verify(
            &path,
            "C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2",
        )?;
        verify(
            &path.with_file_name("WinDivert64.sys"),
            "8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2",
        )?;
        let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
        let module = unsafe { LoadLibraryExW(wide.as_ptr(), std::ptr::null_mut(), 0x100 | 0x800) };
        if module.is_null() {
            return Err(io::Error::last_os_error());
        }
        macro_rules! symbol {
            ($name:literal, $ty:ty) => {{
                let p = unsafe { GetProcAddress(module, concat!($name, "\0").as_ptr().cast()) };
                if p.is_null() {
                    let e = io::Error::last_os_error();
                    unsafe {
                        FreeLibrary(module);
                    }
                    return Err(e);
                }
                unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }
        Ok(Arc::new(Self {
            module,
            _dll_lock: dll_lock,
            _driver_lock: driver_lock,
            open: symbol!("WinDivertOpen", Open),
            recv: symbol!("WinDivertRecv", Recv),
            send: symbol!("WinDivertSend", SendFn),
            recv_ex: symbol!("WinDivertRecvEx", RecvEx),
            send_ex: symbol!("WinDivertSendEx", SendEx),
            shutdown: symbol!("WinDivertShutdown", Shutdown),
            close: symbol!("WinDivertClose", Close),
            set_param: symbol!("WinDivertSetParam", SetParam),
        }))
    }
    /// Handles with a higher `priority` see a packet first. A packet that a handle sends again is
    /// only seen by handles with a lower priority.
    pub fn open(
        self: &Arc<Self>,
        filter: &str,
        layer: i32,
        priority: i16,
        flags: u64,
    ) -> io::Result<Handle> {
        let filter = CString::new(filter).map_err(|_| io::Error::other("Invalid filter"))?;
        let h = unsafe { (self.open)(filter.as_ptr(), layer, priority, flags) };
        if h == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle {
            h,
            api: Arc::clone(self),
        })
    }
}
#[cfg(test)]
impl Divert {
    /// Asks WinDivert.dll, without the driver, whether a filter takes a packet.
    pub fn matches(&self, filter: &str, packet: &[u8], addr: &Address) -> Result<bool, String> {
        type Compile = unsafe extern "C" fn(
            *const c_char, i32, *mut c_char, u32, *mut *const c_char, *mut u32,
        ) -> i32;
        type Eval = unsafe extern "C" fn(*const c_char, *const u8, u32, *const Address) -> i32;
        let filter = CString::new(filter).map_err(|e| e.to_string())?;
        // SAFETY: the signatures are those of windivert.h 2.2 and all pointers outlive the calls.
        unsafe {
            let find = |name: &[u8]| GetProcAddress(self.module, name.as_ptr().cast());
            let compile = find(b"WinDivertHelperCompileFilter\0");
            let eval = find(b"WinDivertHelperEvalFilter\0");
            assert!(!compile.is_null() && !eval.is_null());
            let compile = std::mem::transmute::<*mut c_void, Compile>(compile);
            let eval = std::mem::transmute::<*mut c_void, Eval>(eval);
            let (mut reason, mut at) = (std::ptr::null(), 0);
            if compile(filter.as_ptr(), 0, std::ptr::null_mut(), 0, &mut reason, &mut at) == 0 {
                let reason = if reason.is_null() { "?".into() } else { std::ffi::CStr::from_ptr(reason).to_string_lossy() };
                return Err(format!("{reason} at {at}"));
            }
            Ok(eval(filter.as_ptr(), packet.as_ptr(), packet.len() as u32, addr) != 0)
        }
    }

    /// The mean time of one test of a packet, with a filter that is compiled as for the driver.
    pub fn time_filter(&self, filter: &str, packet: &[u8], addr: &Address, count: u32) -> std::time::Duration {
        type Compile = unsafe extern "C" fn(
            *const c_char, i32, *mut c_char, u32, *mut *const c_char, *mut u32,
        ) -> i32;
        type Eval = unsafe extern "C" fn(*const c_char, *const u8, u32, *const Address) -> i32;
        let filter = CString::new(filter).unwrap();
        let mut object = vec![0u8; 8192];
        // SAFETY: as in `matches`.
        unsafe {
            let find = |name: &[u8]| GetProcAddress(self.module, name.as_ptr().cast());
            let compile = std::mem::transmute::<*mut c_void, Compile>(find(b"WinDivertHelperCompileFilter\0"));
            let eval = std::mem::transmute::<*mut c_void, Eval>(find(b"WinDivertHelperEvalFilter\0"));
            let done = compile(filter.as_ptr(), 0, object.as_mut_ptr().cast(), 8192, std::ptr::null_mut(), std::ptr::null_mut());
            assert_ne!(done, 0);
            let start = std::time::Instant::now();
            for _ in 0..count {
                std::hint::black_box(eval(object.as_ptr().cast(), packet.as_ptr(), packet.len() as u32, addr));
            }
            start.elapsed() / count
        }
    }
}
impl Drop for Divert {
    fn drop(&mut self) {
        unsafe {
            FreeLibrary(self.module);
        }
    }
}
pub struct Handle {
    h: isize,
    api: Arc<Divert>,
}
impl Handle {
    pub fn recv(&self, buf: &mut [u8], addr: &mut Address) -> io::Result<usize> {
        let len = u32::try_from(buf.len()).map_err(|_| io::Error::other("buffer too large"))?;
        let mut n = 0;
        if unsafe { (self.api.recv)(self.h, buf.as_mut_ptr(), len, &mut n, addr) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if n > len {
            return Err(io::Error::other("Invalid receive length"));
        }
        Ok(n as usize)
    }
    pub fn send(&self, buf: &[u8], addr: &Address) -> io::Result<()> {
        let len = u32::try_from(buf.len()).map_err(|_| io::Error::other("buffer too large"))?;
        let mut n = 0;
        if unsafe { (self.api.send)(self.h, buf.as_ptr(), len, &mut n, addr) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if n != len {
            return Err(io::Error::other("Short reinjection"));
        }
        Ok(())
    }
    /// Waits for at least one packet and returns all that are ready and fit, one after the other in
    /// `buf`: the bytes and the number of packets. At most 255 packets.
    pub fn recv_batch(&self, buf: &mut [u8], addrs: &mut [Address]) -> io::Result<(usize, usize)> {
        let len = u32::try_from(buf.len()).map_err(|_| io::Error::other("buffer too large"))?;
        let mut addr_len = std::mem::size_of_val(addrs) as u32;
        let mut n = 0;
        // SAFETY: both buffers are valid for the given lengths. Without OVERLAPPED the call waits.
        if unsafe {
            (self.api.recv_ex)(
                self.h, buf.as_mut_ptr(), len, &mut n, 0, addrs.as_mut_ptr(), &mut addr_len, std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let count = addr_len as usize / std::mem::size_of::<Address>();
        if n > len || count > addrs.len() {
            return Err(io::Error::other("Invalid receive length"));
        }
        Ok((n as usize, count))
    }
    /// Sends the packets that follow each other in `buf`, one for each address.
    pub fn send_batch(&self, buf: &[u8], addrs: &[Address]) -> io::Result<()> {
        let len = u32::try_from(buf.len()).map_err(|_| io::Error::other("buffer too large"))?;
        // SAFETY: both buffers are valid for the given lengths. Without OVERLAPPED the call waits.
        if unsafe {
            (self.api.send_ex)(
                self.h, buf.as_ptr(), len, std::ptr::null_mut(), 0, addrs.as_ptr(),
                std::mem::size_of_val(addrs) as u32, std::ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn shutdown(&self) {
        unsafe {
            (self.api.shutdown)(self.h, 1);
        }
    }
    pub fn set_param(&self, param: i32, value: u64) -> io::Result<()> {
        if unsafe { (self.api.set_param)(self.h, param, value) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe {
            (self.api.close)(self.h);
        }
    }
}
