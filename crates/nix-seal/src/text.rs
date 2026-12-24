//! Small text helpers: dates, short fingerprints, lists and escapes.

use std::collections::BTreeSet;

use seal_core::{Digest, PartyName};

/// The first 32 of 128 characters: enough to compare by eye, and still 128 bits.
pub(crate) fn short(fingerprint: &Digest) -> String {
    fingerprint.to_string().chars().take(32).collect()
}

/// `a, b, c`
pub(crate) fn list(items: impl IntoIterator<Item = impl ToString>) -> String {
    let items: Vec<String> = items.into_iter().map(|item| item.to_string()).collect();
    items.join(", ")
}

/// The targets that can read a secret.
pub(crate) fn readers(targets: &BTreeSet<PartyName>) -> String {
    if targets.is_empty() {
        "only admins".to_owned()
    } else {
        list(targets)
    }
}

/// A path as one word for a shell, so that a command can be copied. Characters
/// that [`printable`] would change are written as Bash and Zsh read them.
pub(crate) fn quote(text: &str) -> String {
    let is_plain = |c: char| c.is_ascii_alphanumeric() || "/._-+@".contains(c);
    if !text.is_empty() && text.chars().all(is_plain) {
        return text.to_owned();
    }
    if !text.chars().any(is_control) {
        return format!("'{}'", text.replace('\'', "'\\''"));
    }
    let escape = |c: char| match c {
        '\'' | '\\' => format!("\\{c}"),
        c if is_control(c) => format!("\\u{:04x}", u32::from(c)),
        c => c.to_string(),
    };
    format!("$'{}'", text.chars().map(escape).collect::<String>())
}

/// Show characters that could control the terminal, or reorder the line, as
/// escapes. Line ends stay.
pub(crate) fn printable(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_control(c) && c != '\n' {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// Colour the labels that start a line. Only for text that is [`printable`].
pub(crate) fn coloured(message: &str) -> String {
    let colour = |line: &str| {
        let label = line.split_inclusive([':', '.']).next().unwrap_or_default();
        let code = match label {
            "Error:" => 31,
            "Warning:" => 33,
            "Next:" => 36,
            "Generated:" | "Shared:" | "Saved." => 32,
            _ => return line.to_owned(),
        };
        line.replacen(label, &format!("\u{1b}[1;{code}m{label}\u{1b}[0m"), 1)
    };
    message.split_inclusive('\n').map(colour).collect()
}

/// Text of somebody else, as at most one line of a small terminal. What continues
/// on the next line could look like a message of this program.
pub(crate) fn one_line(text: &str) -> String {
    let words: Vec<&str> = text.split_whitespace().collect();
    let mut columns = 0_usize;
    let fits = |c: &char| {
        // From here on, characters can be two columns wide.
        columns = columns.saturating_add(if *c < '\u{1100}' { 1 } else { 2 });
        columns <= 75
    };
    printable(&words.join(" "))
        .chars()
        .take_while(fits)
        .collect()
}

fn is_control(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

/// The UTC calendar date as `YYYY-MM-DD`. Years 1970 to 9999.
pub(crate) fn date(seconds_since_1970: u64) -> String {
    let mut day = seconds_since_1970.wrapping_div(24 * 60 * 60);
    let mut year = 1970_u64;
    loop {
        let length = if is_leap(year) { 366 } else { 365 };
        if day < length || year == 9999 {
            break;
        }
        day = day.saturating_sub(length);
        year = year.saturating_add(1);
    }
    let february = if is_leap(year) { 29 } else { 28 };
    let mut month = 1_u64;
    for length in [31, february, 31, 30, 31, 30, 31, 31, 30, 31, 30] {
        if day < length {
            break;
        }
        day = day.saturating_sub(length);
        month = month.saturating_add(1);
    }
    format!("{year:04}-{month:02}-{:02}", day.saturating_add(1))
}

fn is_leap(year: u64) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

#[cfg(test)]
mod tests {
    use super::{coloured, date, one_line, printable, quote};

    #[test]
    fn dates() {
        // Expected values from `date -u -d @SECONDS +%F`.
        for (seconds, expected) in [
            (0, "1970-01-01"),
            (86_399, "1970-01-01"),
            (86_400, "1970-01-02"),
            (951_782_400, "2000-02-29"),
            (951_868_800, "2000-03-01"),
            (1_767_225_599, "2025-12-31"),
            (1_767_225_600, "2026-01-01"),
            (1_830_211_200, "2027-12-31"),
            (4_107_542_400, "2100-03-01"),
        ] {
            assert_eq!(date(seconds), expected, "{seconds}");
        }
    }

    #[test]
    fn quoted_for_a_shell() {
        for (text, expected) in [
            ("/a/b-1.cms", "/a/b-1.cms"),
            ("a b", "'a b'"),
            ("a'; rm x", "'a'\\''; rm x'"),
            ("$(x)", "'$(x)'"),
            ("", "''"),
            ("a\nb'\\\u{1b}", "$'a\\u000ab\\'\\\\\\u001b'"),
        ] {
            assert_eq!(quote(text), expected);
        }
    }

    #[test]
    fn a_description_fits_on_one_line() {
        assert_eq!(one_line(" GitHub,\n\u{2003} Settings "), "GitHub, Settings");
        assert_eq!(one_line(&"x".repeat(76)), "x".repeat(75));
        // An invisible letter, two columns wide.
        assert_eq!(one_line(&"\u{3164}".repeat(76)).chars().count(), 37);
        assert_eq!(one_line(&"\u{1b}".repeat(76)).len(), 75);
    }

    #[test]
    fn only_labels_have_a_colour() {
        for (message, expected) in [
            (
                "Error: no Error: here\nNext: run x\n",
                "\u{1b}[1;31mError:\u{1b}[0m no Error: here\n\u{1b}[1;36mNext:\u{1b}[0m run x\n",
            ),
            ("Saved.", "\u{1b}[1;32mSaved.\u{1b}[0m"),
            ("Saved in /a\n  Error: b", "Saved in /a\n  Error: b"),
            ("", ""),
        ] {
            assert_eq!(coloured(message), expected);
        }
    }

    #[test]
    fn terminal_controls_are_shown() {
        let text = printable("a\u{1b}[2J\r\u{202e}b\u{e9}\nc");
        assert_eq!(text, "a\\u{1b}[2J\\r\\u{202e}b\u{e9}\nc");
    }
}
