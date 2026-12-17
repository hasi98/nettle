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
type Shutdown = unsafe extern "C" fn(isize, i32) -> i32;
type Close = unsafe extern "C" fn(isize) -> i32;
type SetParam = unsafe extern "C" fn(isize, i32, u64) -> i32;
pub struct Divert {
    module: *mut c_void,
    open: Open,
    recv: Recv,
    send: SendFn,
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
            shutdown: symbol!("WinDivertShutdown", Shutdown),
            close: symbol!("WinDivertClose", Close),
            set_param: symbol!("WinDivertSetParam", SetParam),
        }))
    }
    pub fn open(self: &Arc<Self>, filter: &str, layer: i32, flags: u64) -> io::Result<Handle> {
        let filter = CString::new(filter).map_err(|_| io::Error::other("Invalid filter"))?;
        let h = unsafe { (self.open)(filter.as_ptr(), layer, 0, flags) };
        if h == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle {
            h,
            api: Arc::clone(self),
        })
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
