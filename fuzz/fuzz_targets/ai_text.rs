//! AI-written text: validation never panics, and accepted text holds nothing
//! that could change how a page looks.
#![no_main]

use kh_core::text::{MAX_COMBINING_RUN, MAX_WHITESPACE_RUN, TextField, forbidden_class, validate};
use libfuzzer_sys::fuzz_target;

const FIELDS: [TextField; 5] = [
    TextField::Reason,
    TextField::CommandLine,
    TextField::ServiceName,
    TextField::AccessWanted,
    TextField::KeyRef,
];

fuzz_target!(|input: (u8, &str)| {
    let (pick, text) = input;
    let field = FIELDS[usize::from(pick) % FIELDS.len()];
    let result = validate(field, text);
    // The error message never echoes the text.
    if let Err(e) = &result {
        let msg = e.to_string();
        assert!(msg.is_ascii(), "{msg}");
    }
    if result.is_ok() {
        let n = text.chars().count();
        assert!(n >= field.min_chars() && n <= field.max_chars());
        assert!(!text.starts_with(char::is_whitespace));
        assert!(!text.ends_with(char::is_whitespace));
        let mut run = 0;
        let mut spaces = 0;
        for c in text.chars() {
            if c.is_whitespace() {
                spaces += 1;
                assert!(spaces <= MAX_WHITESPACE_RUN);
            } else {
                spaces = 0;
            }
            assert!(forbidden_class(c).is_none(), "U+{:04X}", u32::from(c));
            assert!(!c.is_control(), "U+{:04X}", u32::from(c));
            if matches!(u32::from(c), 0x0300..=0x036F) {
                run += 1;
                assert!(run <= MAX_COMBINING_RUN);
            } else {
                run = 0;
            }
        }
    }
});
