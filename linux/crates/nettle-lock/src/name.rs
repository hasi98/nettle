// SPDX-License-Identifier: GPL-3.0-or-later

//! The name of the PC that manages a lock. It comes from that PC, and an administrator reads it in
//! the command that they are asked to allow.

/// In characters.
pub const MAX_NAME: usize = 40;

/// Letters that fonts draw as nothing.
const INVISIBLE: [char; 4] = ['\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}'];

/// One line of at most 40 ordinary characters: letters and digits of any language, single spaces
/// inside, and `-` `_` `.` `,` `'` `(` `)` `+` `&` `#`. It does not start with `-`, like an option does.
pub fn is_owner_name(name: &str) -> bool {
    let ordinary = |c: char| (c.is_alphanumeric() && !INVISIBLE.contains(&c)) || " -_.,'()+&#".contains(c);
    (1..=MAX_NAME).contains(&name.chars().count())
        && name.chars().all(ordinary)
        && name.trim() == name
        && !name.contains("  ")
        && !name.starts_with('-')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn takes_names_of_computers_and_nothing_that_could_mislead() {
        for good in ["DESKTOP-7Q2", "Büro PC", "Anna's PC (2)", "書斎", "a", &"x".repeat(MAX_NAME)] {
            assert!(is_owner_name(good), "{good}");
        }
        for bad in [
            "", " ", " a", "a ", "a  b", "a\nb", "a\tb", "a\u{a0}b", "--json", "-x", "a\u{202e}b", "a\u{200b}b", "a\u{3164}b",
            "a\u{1b}[2J", "$(id)", "\"a\"", "a;b", "a/b", "<b>", "🔒", &"x".repeat(MAX_NAME + 1),
        ] {
            assert!(!is_owner_name(bad), "{bad:?}");
        }
    }
}
