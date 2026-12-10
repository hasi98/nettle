// SPDX-License-Identifier: GPL-3.0-or-later

//! Extracts Windows executable icons via `SHGetFileInfoW`, converts to PNG, and caches on disk.

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

use base64::Engine;
use windows::core::PCWSTR;
use windows::Win32::Graphics::Gdi::{
    DeleteObject, GetDC, GetDIBits, GetObjectW, ReleaseDC, BITMAP, BITMAPINFO, BITMAPINFOHEADER,
    BI_RGB, DIB_RGB_COLORS, HGDIOBJ,
};
use windows::Win32::Storage::FileSystem::FILE_ATTRIBUTE_NORMAL;
use windows::Win32::UI::Shell::{SHGetFileInfoW, SHFILEINFOW, SHGFI_ICON, SHGFI_LARGEICON};
use windows::Win32::UI::WindowsAndMessaging::{DestroyIcon, GetIconInfo, ICONINFO};

pub fn icon_cache_dir() -> PathBuf {
    let local_app_data = std::env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    local_app_data.join("Nettle").join("icon-cache")
}

pub fn icon_cache_key(exe_path: &str, modified_secs: Option<u64>) -> String {
    let mut hasher = DefaultHasher::new();
    exe_path.hash(&mut hasher);
    modified_secs.hash(&mut hasher);
    format!("{:016x}.png", hasher.finish())
}

fn file_modified_secs(path: &Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| d.as_secs())
}

pub fn get_app_icon_data_uri(exe_path: &str) -> Option<String> {
    let path = Path::new(exe_path);
    if !path.is_absolute() || !path.exists() {
        return None;
    }

    let modified = file_modified_secs(path);
    let cache_dir = icon_cache_dir();
    let cache_file = cache_dir.join(icon_cache_key(exe_path, modified));

    if let Ok(cached) = std::fs::read(&cache_file)
        && !cached.is_empty()
    {
        let b64 = base64::engine::general_purpose::STANDARD.encode(&cached);
        return Some(format!("data:image/png;base64,{b64}"));
    }

    let png_bytes = extract_icon_png(exe_path)?;
    if std::fs::create_dir_all(&cache_dir).is_ok() {
        let _ = std::fs::write(&cache_file, &png_bytes);
    }

    let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
    Some(format!("data:image/png;base64,{b64}"))
}

fn extract_icon_png(exe_path: &str) -> Option<Vec<u8>> {
    let wide: Vec<u16> = exe_path.encode_utf16().chain(std::iter::once(0)).collect();
    let mut shfi = SHFILEINFOW::default();

    let res = unsafe {
        SHGetFileInfoW(
            PCWSTR(wide.as_ptr()),
            FILE_ATTRIBUTE_NORMAL,
            Some(&mut shfi),
            std::mem::size_of::<SHFILEINFOW>() as u32,
            SHGFI_ICON | SHGFI_LARGEICON,
        )
    };
    if res == 0 || shfi.hIcon.is_invalid() {
        return None;
    }

    let mut icon_info = ICONINFO::default();
    let ok_info = unsafe { GetIconInfo(shfi.hIcon, &mut icon_info) };
    if ok_info.is_err() {
        unsafe {
            let _ = DestroyIcon(shfi.hIcon);
        }
        return None;
    }

    let mut bmp = BITMAP::default();
    let got_bmp = if !icon_info.hbmColor.is_invalid() {
        unsafe {
            GetObjectW(
                HGDIOBJ(icon_info.hbmColor.0),
                std::mem::size_of::<BITMAP>() as i32,
                Some(&mut bmp as *mut BITMAP as *mut _),
            )
        }
    } else {
        0
    };

    let png_bytes = if got_bmp > 0 && bmp.bmWidth > 0 && bmp.bmHeight > 0 {
        let width = bmp.bmWidth as u32;
        let height = bmp.bmHeight as u32;
        let mut pixels = vec![0u8; (width * height * 4) as usize];

        let mut bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32), // top-down
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                ..Default::default()
            },
            ..Default::default()
        };

        let hdc = unsafe { GetDC(None) };
        let scanlines = unsafe {
            GetDIBits(
                hdc,
                icon_info.hbmColor,
                0,
                height,
                Some(pixels.as_mut_ptr() as *mut _),
                &mut bmi,
                DIB_RGB_COLORS,
            )
        };
        unsafe {
            let _ = ReleaseDC(None, hdc);
        }

        if scanlines > 0 {
            let mut has_alpha = false;
            for chunk in pixels.as_chunks_mut::<4>().0 {
                chunk.swap(0, 2); // BGRA -> RGBA
                if chunk[3] != 0 {
                    has_alpha = true;
                }
            }
            if !has_alpha {
                for chunk in pixels.as_chunks_mut::<4>().0 {
                    chunk[3] = 255;
                }
            }
            encode_rgba_png(width, height, &pixels)
        } else {
            None
        }
    } else {
        None
    };

    unsafe {
        if !icon_info.hbmColor.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(icon_info.hbmColor.0));
        }
        if !icon_info.hbmMask.is_invalid() {
            let _ = DeleteObject(HGDIOBJ(icon_info.hbmMask.0));
        }
        let _ = DestroyIcon(shfi.hIcon);
    }

    png_bytes
}

fn encode_rgba_png(width: u32, height: u32, rgba: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut out, width, height);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().ok()?;
        writer.write_image_data(rgba).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn icon_cache_key_changes_with_path_and_mtime() {
        let k1 = icon_cache_key(r"C:\Apps\foo.exe", Some(100));
        let k2 = icon_cache_key(r"C:\Apps\foo.exe", Some(100));
        let k3 = icon_cache_key(r"C:\Apps\foo.exe", Some(200));
        let k4 = icon_cache_key(r"C:\Apps\bar.exe", Some(100));

        assert_eq!(k1, k2);
        assert_ne!(k1, k3);
        assert_ne!(k1, k4);
        assert!(k1.ends_with(".png"));
    }
}
