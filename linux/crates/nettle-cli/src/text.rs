// SPDX-License-Identifier: GPL-3.0-or-later

//! Text for the terminal: safe names, sizes, times, tables, bars and colours.

use std::sync::OnceLock;

use nettle_core::alerts::format_bytes;
use serde_json::Value;

use crate::term;

/// What standard output can show. Pipes and files get full names and no colours.
#[derive(Default)]
pub struct Style {
    /// Columns of the terminal, or `None` when the output is not a terminal.
    pub width: Option<usize>,
    pub color: bool,
    /// Whether bars and "…" can be shown, going by the language settings.
    pub unicode: bool,
}

static STYLE: OnceLock<Style> = OnceLock::new();

pub fn setup() {
    let env = |name: &str| std::env::var(name).ok().filter(|v| !v.is_empty());
    let width = term::stdout_is_terminal().then(|| term::size().0);
    let color = width.is_some() && env("NO_COLOR").is_none() && env("TERM").is_some_and(|t| t != "dumb");
    let language = env("LC_ALL").or_else(|| env("LC_CTYPE")).or_else(|| env("LANG")).unwrap_or_default();
    let unicode = language.to_ascii_uppercase().replace('-', "").contains("UTF8");
    let _ = STYLE.set(Style { width, color, unicode });
}

/// Plain until `setup` runs, as in tests.
pub fn style() -> &'static Style {
    STYLE.get_or_init(Style::default)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Color {
    Bold,
    Dim,
    Red,
    Green,
    Yellow,
    Cyan,
}

pub fn paint(text: &str, color: Color) -> String {
    if !style().color || text.is_empty() {
        return text.to_string();
    }
    let code = match color {
        Color::Bold => 1,
        Color::Dim => 2,
        Color::Red => 31,
        Color::Green => 32,
        Color::Yellow => 33,
        Color::Cyan => 36,
    };
    format!("\x1b[{code}m{text}\x1b[0m")
}

/// App and host names come from other programs and the network. Remove control characters so
/// they cannot send commands to the terminal, and invisible ones that reorder text.
pub fn clean(text: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
    };
    text.chars().map(|c| if hidden(c) { '?' } else { c }).collect()
}

pub fn clean_lines(text: &str) -> String {
    text.lines().map(clean).collect::<Vec<_>>().join("\n")
}

pub fn text(value: &Value) -> String {
    text_or(value, "-")
}

pub fn text_or(value: &Value, missing: &str) -> String {
    value.as_str().filter(|s| !s.is_empty()).map_or_else(|| missing.into(), clean)
}

pub fn number(value: &Value) -> u64 {
    value.as_u64().unwrap_or(0)
}

pub fn size(value: &Value) -> String {
    format_bytes(number(value), false)
}

pub fn speed(value: &Value) -> String {
    format!("{}/s", size(value))
}

pub fn rows(value: &Value) -> &[Value] {
    value.as_array().map_or(&[], Vec::as_slice)
}

pub fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn time(value: &Value) -> term::LocalTime {
    term::local_time(value.as_i64().unwrap_or(0))
}

pub fn clock(value: &Value) -> String {
    let t = time(value);
    format!("{:02}:{:02}:{:02}", t.hour, t.minute, t.second)
}

pub fn date(value: &Value) -> String {
    let t = time(value);
    format!("{:04}-{:02}-{:02}", t.year, t.month, t.day)
}

/// Such as `2026-12-24 13:05`.
pub fn date_time(value: &Value) -> String {
    let t = time(value);
    format!("{} {:02}:{:02}", date(value), t.hour, t.minute)
}

/// The time for today, otherwise the date.
pub fn when(value: &Value, now: i64) -> String {
    if value.as_i64().is_none() {
        return "-".into();
    }
    let day = date(value);
    if day == date(&now.into()) { clock(value) } else { day }
}

pub fn duration(seconds: i64) -> String {
    let n = seconds.max(0) as u64;
    match n {
        0..=119 => count(n, "second", "seconds"),
        120..=7199 => count(n / 60, "minute", "minutes"),
        7200..=172_799 => count(n / 3600, "hour", "hours"),
        _ => count(n / 86_400, "day", "days"),
    }
}

/// A bar as long as `part` of `whole`, at most `width` characters. Anything above zero is visible.
pub fn bar(part: u64, whole: u64, width: usize) -> String {
    if part == 0 || whole == 0 || width == 0 {
        return String::new();
    }
    let share = (part as f64 / whole as f64).min(1.0);
    if !style().unicode {
        return "#".repeat(((share * width as f64).round() as usize).max(1));
    }
    let eighths = ((share * width as f64 * 8.0).round() as usize).max(1);
    let end = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"][eighths % 8];
    "█".repeat(eighths / 8) + end
}

/// Breaks text between words so that it fits after an indent.
pub fn wrap(text: &str, indent: usize, width: Option<usize>) -> String {
    let room = width.map_or(usize::MAX, |w| w.saturating_sub(indent).max(20));
    let mut out = String::new();
    for paragraph in text.lines() {
        let mut line = String::new();
        for word in clean(paragraph).split(' ') {
            if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > room {
                out.push_str(&format!("{:indent$}{line}\n", ""));
                line.clear();
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        if !line.is_empty() {
            out.push_str(&format!("{:indent$}{line}\n", ""));
        }
    }
    out
}

#[derive(Clone, Debug)]
pub struct Cell {
    text: String,
    /// Characters at the end that stay when the text is shortened, such as a port.
    keep: usize,
    color: Option<Color>,
}

impl Cell {
    pub fn with_end(text: String, end: &str) -> Self {
        Self { text: text + end, keep: end.chars().count(), color: None }
    }

    pub fn color(mut self, color: Color) -> Self {
        self.color = Some(color);
        self
    }
}

impl From<String> for Cell {
    fn from(text: String) -> Self {
        Self { text, keep: 0, color: None }
    }
}

impl From<&str> for Cell {
    fn from(text: &str) -> Self {
        text.to_string().into()
    }
}

#[derive(Clone, Copy, PartialEq)]
pub enum Cut {
    Never,
    Start,
    End,
}

const SHORTEST: usize = 8;

fn fit(cell: &Cell, width: usize, cut: Cut) -> String {
    let length = cell.text.chars().count();
    if length <= width || cut == Cut::Never {
        return cell.text.clone();
    }
    let mark = if style().unicode { '…' } else { '~' };
    let chars: Vec<char> = cell.text.chars().collect();
    let (name, end) = chars.split_at(length - cell.keep.min(length));
    let Some(room) = width.checked_sub(end.len() + 1).filter(|r| *r > 0) else {
        // No space for even one letter of the name.
        return chars[..width].iter().collect();
    };
    let name: Vec<char> = match cut {
        Cut::Start => std::iter::once(mark).chain(name[name.len() - room..].iter().copied()).collect(),
        _ => name[..room].iter().copied().chain([mark]).collect(),
    };
    name.iter().chain(end).collect()
}

/// One line with aligned cells.
pub fn line(cells: &[Cell], widths: &[usize], right: &[bool], cuts: &[Cut]) -> String {
    let mut out = String::new();
    let mut gap = 0;
    for (i, cell) in cells.iter().enumerate() {
        let shown = fit(cell, widths[i], cuts[i]);
        let padding = widths[i].saturating_sub(shown.chars().count());
        let (before, after) = if right[i] { (padding, 0) } else { (0, padding) };
        if !shown.is_empty() {
            out.push_str(&" ".repeat(gap + before));
            out.push_str(&cell.color.map_or_else(|| shown.clone(), |c| paint(&shown, c)));
            gap = 0;
        } else {
            gap += before;
        }
        gap += after + 2;
    }
    out
}

/// Marks in front of a header: '>' aligns the column to the right. When the terminal is too narrow,
/// '~' may lose the end of its text and '^' the start.
pub fn table_with_width(headers: &[&str], rows: &[Vec<Cell>], width: Option<usize>) -> String {
    let right: Vec<bool> = headers.iter().map(|h| h.starts_with('>')).collect();
    let cuts: Vec<Cut> = headers
        .iter()
        .map(|h| match h.chars().next() {
            Some('~') => Cut::End,
            Some('^') => Cut::Start,
            _ => Cut::Never,
        })
        .collect();
    let titles: Vec<Cell> =
        headers.iter().map(|h| Cell::from(h.trim_start_matches(['>', '~', '^'])).color(Color::Bold)).collect();
    let title_widths: Vec<usize> = titles.iter().map(|t| t.text.chars().count()).collect();
    let mut widths = title_widths.clone();
    for row in rows {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.text.chars().count());
        }
    }
    if let Some(limit) = width {
        let mut total = widths.iter().sum::<usize>() + 2 * widths.len().saturating_sub(1);
        while total > limit {
            let widest = (0..widths.len())
                .filter(|&i| cuts[i] != Cut::Never && widths[i] > SHORTEST.max(title_widths[i]))
                .max_by_key(|&i| widths[i]);
            let Some(i) = widest else { break };
            widths[i] -= 1;
            total -= 1;
        }
    }
    let mut out = String::new();
    for row in std::iter::once(&titles).chain(rows) {
        out.push_str(&line(row, &widths, &right, &cuts));
        out.push('\n');
    }
    out
}

pub fn table(headers: &[&str], rows: &[Vec<Cell>]) -> String {
    table_with_width(headers, rows, style().width)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tables_line_up() {
        let out = table(&[">N", "NAME"], &[vec!["1".into(), "é".into()], vec!["200".into(), "b".into()]]);
        assert_eq!(out, "  N  NAME\n  1  é\n200  b\n");
        let out = table(&["A", "B", "C"], &[vec!["1".into(), "".into(), "3".into()], vec!["1".into(), "".into(), "".into()]]);
        assert_eq!(out, "A  B  C\n1     3\n1\n");
    }

    #[test]
    fn narrow_terminals_shorten_names_and_never_numbers() {
        let row = |name: &str, path: &str| {
            vec!["123.45 MB".into(), Cell::with_end(name.into(), ":443 (https)"), Cell::from(path)]
        };
        let rows = [
            row("a-very-long-application-name-for-a-terminal", "/usr/lib/a/very/long/path/that/ends/in/firefox"),
            row("short", "/bin/x"),
        ];
        let out = table_with_width(&[">DOWN", "~APP", "^PATH"], &rows, Some(60));
        assert!(out.lines().all(|l| l.chars().count() <= 60), "{out}");
        assert!(out.lines().skip(1).all(|l| l.starts_with("123.45 MB  ") && l.contains(":443 (https)")), "{out}");
        assert!(out.contains("a-very-") && out.contains("in/firefox"), "{out}");
        // Pipes get everything, and a hopelessly narrow terminal does no harm.
        assert!(table_with_width(&[">DOWN", "~APP", "^PATH"], &rows, None).contains("/usr/lib/a/very"));
        assert!(table_with_width(&[">DOWN", "~APP", "^PATH"], &rows, Some(3)).contains("123.45 MB"));
        assert_eq!(fit(&Cell::with_end("ab".into(), ":443"), 3, Cut::End), "ab:");
    }

    #[test]
    fn names_cannot_control_the_terminal() {
        assert_eq!(clean("a\u{1b}[2Jb\n\u{202e}c"), "a?[2Jb??c");
        assert_eq!(clean_lines("one\ntwo\r\u{7}"), "one\ntwo??");
    }

    #[test]
    fn bars_and_durations() {
        assert_eq!((bar(0, 10, 8), bar(1, 1000, 8), bar(5, 10, 8)), (String::new(), "#".into(), "####".into()));
        assert_eq!((bar(20, 10, 8).len(), bar(1, 0, 8).len()), (8, 0));
        assert_eq!((duration(1), duration(119), duration(7199)), ("1 second".into(), "119 seconds".into(), "119 minutes".into()));
        assert_eq!((duration(-5), duration(86_400 * 3)), ("0 seconds".into(), "3 days".into()));
    }

    #[test]
    fn long_texts_wrap_between_words() {
        assert_eq!(wrap("one two three four five six", 2, Some(22)), "  one two three four\n  five six\n");
        assert_eq!(wrap("a\nb", 1, None), " a\n b\n");
    }
}
