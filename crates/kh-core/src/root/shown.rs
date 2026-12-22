//! What can't be shown on the approval card isn't accepted.

use crate::text::{MAX_COMBINING_RUN, forbidden_class};
use std::fmt;

/// The most characters all arguments of a command may have together.
pub const MAX_ARGS_CHARS: usize = 4000;
/// The most bytes one input file may have.
pub const MAX_FILE_BYTES: usize = 64 * 1024;
/// The most bytes all input files of a run may have together.
pub const MAX_FILES_BYTES: usize = 128 * 1024;

/// Why a text can't be shown whole and as it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShownError {
    /// A control, invisible or text-direction character, or a space that isn't a plain space.
    Character {
        /// Its position, counted in characters from 0.
        position: usize,
        /// Its code point.
        code_point: u32,
    },
    /// Not UTF-8 text.
    NotText,
    /// Longer than allowed.
    TooLong,
}

impl fmt::Display for ShownError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Character {
                position,
                code_point,
            } => write!(
                f,
                "it holds a character that can't be shown (U+{code_point:04X}) at position {position}"
            ),
            Self::NotText => f.write_str("it is not plain text"),
            Self::TooLong => f.write_str("it is too long to show whole"),
        }
    }
}

impl std::error::Error for ShownError {}

fn check(text: &str, lines: bool) -> Result<(), ShownError> {
    let mut combining = 0;
    for (position, c) in text.chars().enumerate() {
        let bad = || ShownError::Character {
            position,
            code_point: u32::from(c),
        };
        if lines && matches!(c, '\n' | '\t') {
            combining = 0;
            continue;
        }
        if forbidden_class(c).is_some() || (c.is_whitespace() && c != ' ') {
            return Err(bad());
        }
        if matches!(u32::from(c), 0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F)
        {
            combining += 1;
            if combining > MAX_COMBINING_RUN {
                return Err(bad());
            }
        } else {
            combining = 0;
        }
    }
    Ok(())
}

/// Checks a single-line text: an argument, a path, a value.
///
/// # Errors
///
/// Returns the first character that can't be shown.
pub fn check_line(text: &str) -> Result<(), ShownError> {
    check(text, false)
}

/// Checks a whole argument list, including its total length.
///
/// # Errors
///
/// Returns the first problem.
pub fn check_args(args: &[String]) -> Result<(), ShownError> {
    let mut chars = 0;
    for a in args {
        check_line(a)?;
        // One more for each argument, so a list of empty ones is bounded too.
        chars += a.chars().count() + 1;
    }
    if chars > MAX_ARGS_CHARS {
        return Err(ShownError::TooLong);
    }
    Ok(())
}

/// Checks an input file's bytes and returns its text.
///
/// # Errors
///
/// Returns the first problem.
pub fn check_file(bytes: &[u8]) -> Result<&str, ShownError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ShownError::TooLong);
    }
    let text = std::str::from_utf8(bytes).map_err(|_| ShownError::NotText)?;
    check(text, true)?;
    Ok(text)
}

/// Text from elsewhere, with anything that can't be shown written out.
#[must_use]
pub fn shown(text: &str) -> String {
    if check_line(text).is_ok() {
        text.to_owned()
    } else {
        text.escape_default().to_string()
    }
}

/// Whether the card should point out letters from outside ASCII, which can pass for others.
#[must_use]
pub fn has_lookalike_risk(text: &str) -> bool {
    !text.is_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_elsewhere_can_hide_nothing() {
        assert_eq!(shown("My key"), "My key");
        assert_eq!(shown("a\u{1b}[2Kb"), "a\\u{1b}[2Kb");
        assert_eq!(shown("a\nb\u{202e}"), "a\\nb\\u{202e}");
    }

    #[test]
    fn hidden_characters_are_refused() {
        for bad in [
            "a\nb",
            "a\tb",
            "a\u{202E}b",
            "a\u{200B}b",
            "a\u{1b}[2K",
            "a\u{A0}b",
            "a\u{3000}b",
            "a\rb",
        ] {
            assert!(check_line(bad).is_err(), "{bad:?}");
        }
        assert!(check_line("--name=a b  c").is_ok());
        assert_eq!(check_file(b"a\n\tb\n"), Ok("a\n\tb\n"));
        for bad in [&b"a\r\n"[..], b"\0", b"\xff", "x\u{202E}".as_bytes()] {
            assert!(check_file(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn sizes_are_refused_not_cut() {
        assert!(check_args(&["x".repeat(MAX_ARGS_CHARS - 1)]).is_ok());
        assert_eq!(
            check_args(&["x".repeat(MAX_ARGS_CHARS)]),
            Err(ShownError::TooLong)
        );
        assert_eq!(
            check_args(&vec![String::new(); MAX_ARGS_CHARS + 1]),
            Err(ShownError::TooLong)
        );
        assert!(check_file(&vec![b'x'; MAX_FILE_BYTES]).is_ok());
        assert_eq!(
            check_file(&vec![b'x'; MAX_FILE_BYTES + 1]),
            Err(ShownError::TooLong)
        );
    }
}
