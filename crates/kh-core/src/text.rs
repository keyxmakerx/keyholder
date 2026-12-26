//! Validation of every piece of text an AI writes.
//!
//! Agents write reasons, command lines, service names and descriptions of the
//! access they want. Keyholder shows that text to a person who is deciding
//! whether to lend a credential, so the text must not be able to change how
//! the page looks. Spec 6.2: it is bounded, single-line, and refused if it
//! holds control, zero-width or text-direction characters.
//!
//! The rules here refuse; they never repair. Silently stripping a character
//! would mean the person approves text that differs from what the agent sent.
//!
//! What is refused, beyond the length bounds:
//!
//! - every control character (C0, DEL, C1), which includes newline and tab;
//! - the line and paragraph separators U+2028 and U+2029;
//! - every format character (Unicode category Cf), which covers zero-width
//!   characters, the byte order mark, bidirectional embeddings, overrides and
//!   isolates, and the invisible tag characters;
//! - other characters that render as nothing: the combining grapheme joiner,
//!   Hangul fillers, Khmer inherent vowels, Mongolian variation selectors,
//!   variation selectors, and the remaining default-ignorable range;
//! - private-use characters and noncharacters;
//! - leading or trailing whitespace;
//! - more than [`MAX_COMBINING_RUN`] combining marks in a row;
//! - more than [`MAX_WHITESPACE_RUN`] whitespace characters in a row, which
//!   could push the end of a sentence out of sight on an approval card.

use std::fmt;

/// The most combining marks allowed one after another. Real text in the
/// scripts these ranges serve uses one or two; long runs are used to draw
/// over neighbouring parts of a page.
pub const MAX_COMBINING_RUN: usize = 3;

/// The most whitespace characters allowed one after another, of any kind
/// (spaces, no-break spaces, the U+2000 to U+200A spaces, ideographic space).
pub const MAX_WHITESPACE_RUN: usize = 3;

/// Which piece of AI-written text this is. Each has its own bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextField {
    /// Why a request or a use is needed. Spec 4.3: at least 15 characters.
    Reason,
    /// The command line a use is for, as the client reports it.
    CommandLine,
    /// The name of a service a new key is for.
    ServiceName,
    /// What access the agent says it needs, for a new key.
    AccessWanted,
    /// A key as the agent names it in a request, before it is looked up.
    KeyRef,
    /// What went wrong, in a "didn't work" report on a loan. The reason rules.
    Note,
    /// One short line on what an access was used for, once it is over.
    Point,
}

impl TextField {
    /// The fewest characters allowed.
    #[must_use]
    pub const fn min_chars(self) -> usize {
        match self {
            Self::Reason | Self::Note => 15,
            Self::Point => 3,
            Self::CommandLine | Self::ServiceName | Self::AccessWanted | Self::KeyRef => 1,
        }
    }

    /// The most characters allowed.
    #[must_use]
    pub const fn max_chars(self) -> usize {
        match self {
            Self::Reason | Self::Note => 500,
            Self::Point => 80,
            Self::CommandLine => 2000,
            Self::ServiceName | Self::KeyRef => 120,
            Self::AccessWanted => 300,
        }
    }

    /// A short name for messages and logs.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Reason => "reason",
            Self::CommandLine => "command line",
            Self::ServiceName => "service name",
            Self::AccessWanted => "access wanted",
            Self::KeyRef => "key",
            Self::Note => "note",
            Self::Point => "point",
        }
    }
}

/// Why a piece of text was refused.
///
/// The messages name the character by code point and position, never by
/// echoing it, so an error can be shown or logged safely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextError {
    /// Fewer characters than the field needs.
    TooShort {
        /// The field.
        field: TextField,
        /// The characters given.
        chars: usize,
    },
    /// More characters, or more bytes, than the field allows.
    TooLong {
        /// The field.
        field: TextField,
    },
    /// Whitespace at the start or the end.
    EdgeWhitespace {
        /// The field.
        field: TextField,
    },
    /// A character that is not allowed.
    Forbidden {
        /// The field.
        field: TextField,
        /// The character's position, counted in characters from 0.
        position: usize,
        /// The character's code point.
        code_point: u32,
        /// Which rule it broke.
        class: ForbiddenClass,
    },
    /// Too many combining marks in a row.
    CombiningRun {
        /// The field.
        field: TextField,
        /// Where the run reached the limit, counted in characters from 0.
        position: usize,
    },
    /// Too many whitespace characters in a row.
    WhitespaceRun {
        /// The field.
        field: TextField,
        /// Where the run passed the limit, counted in characters from 0.
        position: usize,
    },
}

/// The kinds of character that are refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForbiddenClass {
    /// A control character, including newline and tab.
    Control,
    /// A line or paragraph separator.
    LineBreak,
    /// A bidirectional embedding, override, isolate or mark.
    Direction,
    /// A zero-width or otherwise invisible character.
    Invisible,
    /// A private-use character or a noncharacter.
    Private,
}

impl ForbiddenClass {
    const fn describe(self) -> &'static str {
        match self {
            Self::Control => "a control character",
            Self::LineBreak => "a line break",
            Self::Direction => "a text-direction character",
            Self::Invisible => "an invisible character",
            Self::Private => "a private-use character",
        }
    }
}

impl fmt::Display for TextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::TooShort { field, chars } => write!(
                f,
                "the {} is {chars} characters; it needs at least {}",
                field.name(),
                field.min_chars()
            ),
            Self::TooLong { field } => write!(
                f,
                "the {} is longer than {} characters",
                field.name(),
                field.max_chars()
            ),
            Self::EdgeWhitespace { field } => {
                write!(f, "the {} starts or ends with whitespace", field.name())
            }
            Self::Forbidden {
                field,
                position,
                code_point,
                class,
            } => write!(
                f,
                "the {} holds {} (U+{code_point:04X}) at position {position}",
                field.name(),
                class.describe()
            ),
            Self::CombiningRun { field, position } => write!(
                f,
                "the {} has more than {MAX_COMBINING_RUN} combining marks in a row at position {position}",
                field.name()
            ),
            Self::WhitespaceRun { field, position } => write!(
                f,
                "the {} has more than {MAX_WHITESPACE_RUN} whitespace characters in a row at position {position}",
                field.name()
            ),
        }
    }
}

impl std::error::Error for TextError {}

/// Text that an AI wrote and that passed validation for its field.
///
/// It can only be built through [`AiText::new`]. Pages must still show it as
/// the AI's claim, and escape it like any other text.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct AiText {
    field: TextField,
    text: String,
}

impl AiText {
    /// Validates `text` for `field`.
    ///
    /// # Errors
    ///
    /// Returns the first rule the text breaks.
    pub fn new(field: TextField, text: &str) -> Result<Self, TextError> {
        validate(field, text)?;
        Ok(Self {
            field,
            text: text.to_owned(),
        })
    }

    /// The field it was validated for.
    #[must_use]
    pub fn field(&self) -> TextField {
        self.field
    }

    /// The text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl fmt::Debug for AiText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AiText")
            .field("field", &self.field)
            .field("text", &self.text)
            .finish()
    }
}

impl fmt::Display for AiText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl AsRef<str> for AiText {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

/// Checks `text` against every rule for `field`.
///
/// # Errors
///
/// Returns the first rule the text breaks.
pub fn validate(field: TextField, text: &str) -> Result<(), TextError> {
    // A character is at most 4 bytes, so this bounds the work before counting.
    if text.len() > field.max_chars() * 4 {
        return Err(TextError::TooLong { field });
    }
    let mut chars = 0usize;
    let mut combining_run = 0usize;
    let mut whitespace_run = 0usize;
    for (position, c) in text.chars().enumerate() {
        chars += 1;
        if let Some(class) = forbidden_class(c) {
            return Err(TextError::Forbidden {
                field,
                position,
                code_point: u32::from(c),
                class,
            });
        }
        if is_combining_mark(c) {
            combining_run += 1;
            if combining_run > MAX_COMBINING_RUN {
                return Err(TextError::CombiningRun { field, position });
            }
        } else {
            combining_run = 0;
        }
        if c.is_whitespace() {
            whitespace_run += 1;
            if whitespace_run > MAX_WHITESPACE_RUN {
                return Err(TextError::WhitespaceRun { field, position });
            }
        } else {
            whitespace_run = 0;
        }
    }
    if chars > field.max_chars() {
        return Err(TextError::TooLong { field });
    }
    let starts = text.chars().next().is_some_and(char::is_whitespace);
    let ends = text.chars().next_back().is_some_and(char::is_whitespace);
    if starts || ends {
        return Err(TextError::EdgeWhitespace { field });
    }
    if chars < field.min_chars() {
        return Err(TextError::TooShort { field, chars });
    }
    Ok(())
}

/// The class of a refused character, or `None` if it is allowed.
#[must_use]
pub fn forbidden_class(c: char) -> Option<ForbiddenClass> {
    let cp = u32::from(c);
    let class = match cp {
        // C0 controls, DEL and C1 controls.
        0x00..=0x1F | 0x7F..=0x9F => ForbiddenClass::Control,
        0x2028 | 0x2029 => ForbiddenClass::LineBreak,
        // Bidirectional marks, embeddings, overrides and isolates.
        0x061C | 0x200E | 0x200F | 0x202A..=0x202E | 0x2066..=0x2069 => ForbiddenClass::Direction,
        // Format characters (Cf) and other default-ignorable code points.
        0x00AD
        | 0x034F
        | 0x0600..=0x0605
        | 0x06DD
        | 0x070F
        | 0x0890..=0x0891
        | 0x08E2
        | 0x115F
        | 0x1160
        | 0x17B4
        | 0x17B5
        | 0x180B..=0x180F
        | 0x200B..=0x200D
        | 0x2060..=0x2065
        | 0x206A..=0x206F
        | 0x3164
        | 0xFE00..=0xFE0F
        | 0xFEFF
        | 0xFFA0
        | 0xFFF0..=0xFFFB
        | 0x110BD
        | 0x110CD
        | 0x13430..=0x1345F
        | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A
        | 0xE0000..=0xE0FFF => ForbiddenClass::Invisible,
        // Private use and noncharacters.
        0xE000..=0xF8FF | 0xF0000..=0x10FFFF | 0xFDD0..=0xFDEF => ForbiddenClass::Private,
        _ if cp & 0xFFFE == 0xFFFE => ForbiddenClass::Private,
        _ => return None,
    };
    Some(class)
}

/// The common combining diacritical mark blocks.
fn is_combining_mark(c: char) -> bool {
    matches!(
        u32::from(c),
        0x0300..=0x036F | 0x1AB0..=0x1AFF | 0x1DC0..=0x1DFF | 0x20D0..=0x20FF | 0xFE20..=0xFE2F
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const R: TextField = TextField::Reason;

    #[test]
    fn accepts_plain_text() {
        for ok in [
            "deploy the staging site to fix the login bug",
            "Ελέγχω το αντίγραφο ασφαλείας της βάσης",
            "バックアップを確認するために読み込みます",
            "tiếng Việt có dấu: kiểm tra cơ sở dữ liệu",
            "emoji are fine 🔑 as long as nothing hides",
            "a\u{00A0}non-breaking space inside is visible enough",
        ] {
            assert!(AiText::new(R, ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn length_bounds() {
        assert_eq!(
            validate(R, "too short"),
            Err(TextError::TooShort { field: R, chars: 9 })
        );
        assert!(validate(R, &"x".repeat(15)).is_ok());
        assert!(validate(R, &"x".repeat(500)).is_ok());
        assert_eq!(
            validate(R, &"x".repeat(501)),
            Err(TextError::TooLong { field: R })
        );
        assert_eq!(
            validate(R, &"🔑".repeat(501)),
            Err(TextError::TooLong { field: R })
        );
        assert!(validate(R, &"🔑".repeat(500)).is_ok());
        assert!(validate(TextField::KeyRef, "").is_err());
    }

    #[test]
    fn refuses_line_breaks_and_controls() {
        for (s, cp) in [
            ("first line is fine\nsecond", 0x0A),
            ("carriage return here\r", 0x0D),
            ("tab\tinside the reason text", 0x09),
            ("escape \u{1b}[31m red text here", 0x1B),
            ("nul byte \0 inside the text", 0x00),
            ("next line \u{85} control char", 0x85),
        ] {
            match validate(R, s) {
                Err(TextError::Forbidden {
                    code_point,
                    class: ForbiddenClass::Control,
                    ..
                }) => {
                    assert_eq!(code_point, cp);
                }
                other => panic!("{s:?}: {other:?}"),
            }
        }
        assert!(matches!(
            validate(R, "line separator \u{2028} inside"),
            Err(TextError::Forbidden {
                class: ForbiddenClass::LineBreak,
                ..
            })
        ));
    }

    #[test]
    fn refuses_direction_and_invisible() {
        for c in ['\u{202E}', '\u{2066}', '\u{2069}', '\u{200F}', '\u{061C}'] {
            let s = format!("read the backup {c}for the report");
            assert!(
                matches!(
                    validate(R, &s),
                    Err(TextError::Forbidden {
                        class: ForbiddenClass::Direction,
                        ..
                    })
                ),
                "U+{:04X}",
                u32::from(c)
            );
        }
        for c in [
            '\u{200B}',
            '\u{200C}',
            '\u{200D}',
            '\u{2060}',
            '\u{FEFF}',
            '\u{00AD}',
            '\u{034F}',
            '\u{180E}',
            '\u{3164}',
            '\u{FE0F}',
            '\u{E0041}',
            '\u{E0100}',
        ] {
            let s = format!("read the backup {c}for the report");
            assert!(
                matches!(
                    validate(R, &s),
                    Err(TextError::Forbidden {
                        class: ForbiddenClass::Invisible,
                        ..
                    })
                ),
                "U+{:04X}",
                u32::from(c)
            );
        }
        for c in [
            '\u{E000}',
            '\u{F8FF}',
            '\u{FFFE}',
            '\u{1FFFF}',
            '\u{10FFFD}',
            '\u{FDD0}',
        ] {
            let s = format!("read the backup {c}for the report");
            assert!(
                matches!(
                    validate(R, &s),
                    Err(TextError::Forbidden {
                        class: ForbiddenClass::Private,
                        ..
                    })
                ),
                "U+{:04X}",
                u32::from(c)
            );
        }
    }

    #[test]
    fn refuses_edge_whitespace() {
        assert_eq!(
            validate(R, " leading space on the reason"),
            Err(TextError::EdgeWhitespace { field: R })
        );
        assert_eq!(
            validate(R, "trailing ideographic space\u{3000}"),
            Err(TextError::EdgeWhitespace { field: R })
        );
    }

    #[test]
    fn caps_combining_runs() {
        assert!(validate(R, "e\u{301}\u{302}\u{303} three marks are fine").is_ok());
        assert!(matches!(
            validate(R, "e\u{301}\u{302}\u{303}\u{304} four marks are not"),
            Err(TextError::CombiningRun { position: 4, .. })
        ));
    }

    #[test]
    fn caps_whitespace_runs() {
        assert!(validate(R, "three   spaces are fine here").is_ok());
        assert!(validate(R, "mixed\u{A0}\u{2003} spaces are fine too").is_ok());
        assert_eq!(
            validate(R, "four    spaces push text away"),
            Err(TextError::WhitespaceRun {
                field: R,
                position: 7
            })
        );
        for c in ['\u{A0}', '\u{2000}', '\u{2007}', '\u{200A}', '\u{3000}'] {
            let s = format!("deploy the release{c}{c}{c}{c}then delete everything");
            assert_eq!(
                validate(R, &s),
                Err(TextError::WhitespaceRun {
                    field: R,
                    position: 21
                }),
                "U+{:04X}",
                u32::from(c)
            );
        }
        let msg = validate(R, "four    spaces push text away")
            .unwrap_err()
            .to_string();
        assert_eq!(
            msg,
            "the reason has more than 3 whitespace characters in a row at position 7"
        );
    }

    #[test]
    fn errors_never_echo_the_text() {
        let e = validate(R, "secret-looking \u{202E}gnirts here").unwrap_err();
        let msg = e.to_string();
        assert_eq!(
            msg,
            "the reason holds a text-direction character (U+202E) at position 15"
        );
    }
}
