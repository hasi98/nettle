// SPDX-License-Identifier: GPL-3.0-or-later
//! Saves tables from the app as CSV files. The page never chooses where: only the dialog does.

use std::path::PathBuf;
use std::sync::Mutex;

use serde::Deserialize;
use windows::Win32::Foundation::{ERROR_CANCELLED, HWND};
use windows::Win32::Globalization::{ENUM_DATE_FORMATS_FLAGS, GetDateFormatEx, GetLocaleInfoEx, LOCALE_SLIST};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, COINIT_DISABLE_OLE1DDE, CoCreateInstance, CoInitializeEx,
    CoTaskMemFree, CoUninitialize,
};
use windows::Win32::UI::Shell::Common::COMDLG_FILTERSPEC;
use windows::Win32::UI::Shell::{
    FOS_FORCEFILESYSTEM, FOS_NOREADONLYRETURN, FOS_OVERWRITEPROMPT, FOS_PATHMUSTEXIST, FileSaveDialog,
    IFileSaveDialog, SIGDN_FILESYSPATH,
};
use windows::core::{HSTRING, PCWSTR, w};

#[derive(Debug, Deserialize)]
#[serde(untagged)]
pub enum Cell {
    Number(serde_json::Number),
    Text(String),
    Empty(()),
}

static LAST_SAVED: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Names, paths and domains are chosen by others, and a spreadsheet would run some as formulas.
fn text(value: &str) -> String {
    let formula = value.starts_with(['=', '+', '-', '@', '\t', '\r', '\n', '＝', '＋', '－', '＠']);
    format!("\"{}{}\"", if formula { "'" } else { "" }, value.replace('"', "\"\""))
}

fn csv(header: &[String], rows: &[Vec<Cell>], separator: char) -> String {
    let separator = separator.to_string();
    // Excel only reads UTF-8 correctly when the file starts with this mark.
    let mut out = String::from("\u{feff}");
    out.push_str(&header.iter().map(|h| text(h)).collect::<Vec<_>>().join(&separator));
    out.push_str("\r\n");
    for row in rows {
        let cells = row.iter().map(|cell| match cell {
            Cell::Number(n) => n.to_string(),
            Cell::Text(t) => text(t),
            Cell::Empty(()) => String::new(),
        });
        out.push_str(&cells.collect::<Vec<_>>().join(&separator));
        out.push_str("\r\n");
    }
    out
}

/// Excel splits columns at the separator from the Windows region settings, often a semicolon.
fn list_separator() -> char {
    let mut buffer = [0u16; 8];
    let length = unsafe { GetLocaleInfoEx(PCWSTR::null(), LOCALE_SLIST, Some(&mut buffer)) };
    separator_from(&String::from_utf16_lossy(&buffer[..(length.max(1) - 1) as usize]))
}

fn separator_from(setting: &str) -> char {
    match setting.trim_matches(' ') {
        ";" => ';',
        "\t" => '\t',
        "|" => '|',
        _ => ',',
    }
}

fn today() -> String {
    let mut buffer = [0u16; 16];
    let length = unsafe {
        GetDateFormatEx(w!(""), ENUM_DATE_FORMATS_FLAGS(0), None, w!("yyyy-MM-dd"), Some(&mut buffer), None)
    };
    String::from_utf16_lossy(&buffer[..(length.max(1) - 1) as usize])
}

fn suggested_name(kind: &str, date: &str) -> Result<String, String> {
    match kind {
        "usage" | "connections" => Ok(format!("nettle-{kind}-{date}.csv")),
        _ => Err("Unknown export".into()),
    }
}

/// `None` when the user cancels.
fn ask_where(owner: isize, name: &str) -> windows::core::Result<Option<PathBuf>> {
    struct Com;
    impl Drop for Com {
        fn drop(&mut self) {
            unsafe { CoUninitialize() }
        }
    }
    unsafe {
        CoInitializeEx(None, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE).ok()?;
        let _com = Com;
        let dialog: IFileSaveDialog = CoCreateInstance(&FileSaveDialog, None, CLSCTX_INPROC_SERVER)?;
        dialog.SetOptions(
            dialog.GetOptions()?
                | FOS_FORCEFILESYSTEM
                | FOS_OVERWRITEPROMPT
                | FOS_PATHMUSTEXIST
                | FOS_NOREADONLYRETURN,
        )?;
        dialog.SetFileTypes(&[COMDLG_FILTERSPEC { pszName: w!("CSV file"), pszSpec: w!("*.csv") }])?;
        dialog.SetDefaultExtension(w!("csv"))?;
        dialog.SetFileName(&HSTRING::from(name))?;
        if let Err(error) = dialog.Show(Some(HWND(owner as *mut _))) {
            return if error.code() == ERROR_CANCELLED.to_hresult() { Ok(None) } else { Err(error) };
        }
        let path = dialog.GetResult()?.GetDisplayName(SIGDN_FILESYSPATH)?;
        let chosen = PathBuf::from(String::from_utf16_lossy(path.as_wide()));
        CoTaskMemFree(Some(path.0 as *const _));
        Ok(Some(chosen))
    }
}

/// Returns whether a file was saved.
#[tauri::command]
pub async fn export_csv(
    window: tauri::WebviewWindow,
    kind: String,
    header: Vec<String>,
    rows: Vec<Vec<Cell>>,
) -> Result<bool, String> {
    let name = suggested_name(&kind, &today())?;
    let owner = window.hwnd().map_err(|e| e.to_string())?.0 as isize;
    let saved = tauri::async_runtime::spawn_blocking(move || {
        let Some(path) = ask_where(owner, &name).map_err(|e| format!("Could not open the Save dialog: {}", e.message()))?
        else {
            return Ok(None);
        };
        std::fs::write(&path, csv(&header, &rows, list_separator())).map_err(|e| {
            format!("Could not save the file: {e}. If it is open in another program, close it there and try again.")
        })?;
        Ok::<_, String>(Some(path))
    })
    .await
    .map_err(|e| e.to_string())??;
    let done = saved.is_some();
    if done {
        *LAST_SAVED.lock().unwrap_or_else(|e| e.into_inner()) = saved;
    }
    Ok(done)
}

#[tauri::command]
pub async fn show_export() -> Result<(), String> {
    let path = LAST_SAVED.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let path = path.ok_or("Nothing has been exported yet")?;
    tauri_plugin_opener::reveal_item_in_dir(path).map_err(|_| "The file is no longer there".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(json: &str) -> Vec<Vec<Cell>> {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn writes_a_file_that_excel_reads() {
        let out = csv(
            &["Application".into(), "Downloaded (bytes)".into()],
            &rows(r#"[["Zoë \"Z\" Müller, 東京", 1234567890123], [null, 0], ["two\nlines", -5]]"#),
            ',',
        );
        assert_eq!(
            out,
            "\u{feff}\"Application\",\"Downloaded (bytes)\"\r\n\
             \"Zoë \"\"Z\"\" Müller, 東京\",1234567890123\r\n,0\r\n\"two\nlines\",-5\r\n"
        );
        assert!(out.as_bytes().starts_with(&[0xef, 0xbb, 0xbf]));
        assert!(csv(&["a".into(), "b".into()], &[], ';').ends_with("\"a\";\"b\"\r\n"));
    }

    #[test]
    fn formulas_become_text_but_numbers_stay_numbers() {
        for evil in ["=1+1", "+1", "-2+3", "@SUM(A1)", "\t=1", "\r=1", "\n=1", "＝1+1", "=HYPERLINK(\"http://x\")"] {
            let cell = text(evil);
            assert!(cell.starts_with("\"'") && cell.ends_with('"'), "{evil:?}");
            assert_eq!(cell[2..cell.len() - 1].replace("\"\"", "\""), evil);
        }
        // A quote or separator inside a name cannot end the cell and start a new one.
        assert_eq!(text("a\",=1+1,\""), "\"a\"\",=1+1,\"\"\"");
        for harmless in ["firefox.exe", "C:\\Apps\\a=b.exe", "fe80::1", "2026-12-24 10:20:00", ""] {
            assert_eq!(text(harmless), format!("\"{harmless}\""));
        }
        assert_eq!(csv(&[], &rows("[[-7]]"), ','), "\u{feff}\r\n-7\r\n");
    }

    #[test]
    fn uses_the_separator_of_the_region() {
        for (setting, expected) in [(";", ';'), (",", ','), ("; ", ';'), ("\t", '\t'), ("", ','), ("\"", ','), ("ab", ',')] {
            assert_eq!(separator_from(setting), expected);
        }
        assert!([',', ';', '\t', '|'].contains(&list_separator()));
    }

    #[test]
    fn suggests_a_dated_name_and_nothing_the_page_made_up() {
        assert_eq!(suggested_name("usage", "2026-12-24").unwrap(), "nettle-usage-2026-12-24.csv");
        assert!(suggested_name("..\\..\\evil", "2026-12-24").is_err());
        let today = today();
        assert!(today.len() == 10 && today.starts_with("20") && today.matches('-').count() == 2, "{today}");
    }
}
