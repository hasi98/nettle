// SPDX-License-Identifier: GPL-3.0-or-later
use crate::domain::Domain;
use crate::set::{Builder, DomainSet};

/// In bytes. A longer line is skipped.
pub const MAX_LINE: usize = 1024;
/// The rest of a larger list is ignored.
pub const MAX_LIST_BYTES: u64 = 128 * 1024 * 1024;

/// Lines of a list. Empty lines and comments are in neither number.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Counts {
    pub used: u64,
    /// Not understood, or refused, such as a whole top-level domain.
    pub skipped: u64,
    /// The list was too large, and only the first part is used.
    pub truncated: bool,
}

#[derive(Debug, Clone, Default)]
pub struct BlockList {
    blocked: DomainSet,
    /// `@@||name^` lines. They only count within this list.
    excepted: DomainSet,
    pub counts: Counts,
}

impl BlockList {
    /// `name` in lower case, without a dot at the end.
    pub fn blocks(&self, name: &str) -> bool {
        self.blocked.contains(name) && !self.excepted.contains(name)
    }

    /// The number of different domains that it blocks.
    pub fn len(&self) -> usize {
        self.blocked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.blocked.is_empty()
    }

    /// Bytes on the heap.
    pub fn memory(&self) -> usize {
        self.blocked.memory() + self.excepted.memory()
    }
}

/// Reads hosts files (`0.0.0.0 name`), plain names (also `*.name`), and the Adblock lines
/// `||name^` and `@@||name^` without options. The formats can be mixed.
pub struct ListParser<'a> {
    is_suffix: &'a dyn Fn(&str) -> bool,
    blocked: Builder,
    excepted: Builder,
    counts: Counts,
    bytes: u64,
    /// The start of a line whose end has not arrived.
    line: Vec<u8>,
    too_long: bool,
}

enum Line {
    Nothing,
    Used,
    Skipped,
    Full,
}

impl<'a> ListParser<'a> {
    /// `key`: see [`DomainSet`]. The same random bytes can serve all lists.
    pub fn new(key: [u8; 16], is_suffix: &'a dyn Fn(&str) -> bool) -> Self {
        Self {
            is_suffix,
            blocked: Builder::new(key),
            excepted: Builder::new(key),
            counts: Counts::default(),
            bytes: 0,
            line: Vec::new(),
            too_long: false,
        }
    }

    /// The next piece of the file, cut anywhere. False if the list is too large: stop reading.
    pub fn feed(&mut self, mut data: &[u8]) -> bool {
        while !self.counts.truncated && !data.is_empty() {
            let end = data.iter().position(|b| *b == b'\n');
            let part = &data[..end.unwrap_or(data.len())];
            self.bytes += part.len() as u64 + u64::from(end.is_some());
            if self.bytes > MAX_LIST_BYTES {
                self.counts.truncated = true;
                self.line.clear();
                break;
            }
            if self.line.len() + part.len() > MAX_LINE {
                self.too_long = true;
                self.line.clear();
            } else if !self.too_long {
                self.line.extend_from_slice(part);
            }
            let Some(end) = end else { break };
            self.end_line();
            data = &data[end + 1..];
        }
        !self.counts.truncated
    }

    pub fn finish(mut self) -> BlockList {
        self.end_line();
        BlockList { blocked: self.blocked.build(), excepted: self.excepted.build(), counts: self.counts }
    }

    fn end_line(&mut self) {
        let line = std::mem::take(&mut self.line);
        let result = if std::mem::take(&mut self.too_long) { Line::Skipped } else { self.read(&line) };
        match result {
            Line::Nothing => {}
            Line::Used => self.counts.used += 1,
            Line::Skipped => self.counts.skipped += 1,
            Line::Full => self.counts.truncated = true,
        }
        self.line = line;
        self.line.clear();
    }

    fn read(&mut self, line: &[u8]) -> Line {
        let line = line.strip_prefix(b"\xef\xbb\xbf").unwrap_or(line).trim_ascii();
        // `##.banner` hides a part of all pages. `[Adblock Plus]` is a heading.
        if line.starts_with(b"##") && line.get(2).is_some_and(|b| !b"# \t".contains(b)) {
            return Line::Skipped;
        }
        if line.is_empty() || b"#![".contains(&line[0]) {
            return Line::Nothing;
        }
        let Ok(line) = std::str::from_utf8(line) else { return Line::Skipped };
        let (rule, set) = match line.strip_prefix("@@") {
            Some(rule) => (rule, &mut self.excepted),
            None => (line, &mut self.blocked),
        };
        if let Some(name) = rule.strip_prefix("||") {
            let name = name.strip_suffix('^').filter(|name| !name.starts_with('*'));
            return add(set, name, self.is_suffix);
        }
        if rule.len() < line.len() {
            return Line::Skipped;
        }
        // Only a `#` after a space starts a comment: `example.com##.banner` is about one element.
        let mut words = line.split_ascii_whitespace().take_while(|word| !word.starts_with('#')).peekable();
        if words.next_if(|word| ["0.0.0.0", "127.0.0.1", "::", "::1"].contains(word)).is_none() {
            let name = words.next();
            return if words.next().is_some() { Line::Skipped } else { add(set, name, self.is_suffix) };
        }
        let mut result = Line::Skipped;
        for name in words {
            match add(set, Some(name), self.is_suffix) {
                Line::Full => return Line::Full,
                Line::Used => result = Line::Used,
                _ => {}
            }
        }
        result
    }
}

fn add(set: &mut Builder, name: Option<&str>, is_suffix: &dyn Fn(&str) -> bool) -> Line {
    match name.map(|name| Domain::from_list(name, is_suffix)) {
        Some(Ok(name)) if set.add(name.as_str()) => Line::Used,
        Some(Ok(_)) => Line::Full,
        _ => Line::Skipped,
    }
}
